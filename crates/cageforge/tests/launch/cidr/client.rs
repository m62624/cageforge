// SPDX-License-Identifier: Apache-2.0

//! This test binary also runs as the sandboxed client. Check the actual
//! proxy reply before sending any data through a tunnel.

use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

pub(super) const ARGS: [&str; 4] = ["--ignored", "--exact", "cidr::client::probe", "--nocapture"];
pub(super) const VERIFIED: &str = "CIDR probe verified";
pub(super) const READY: &str = "CIDR parent ready";
const TIMEOUT: Duration = Duration::from_secs(8);

#[test]
#[ignore = "fixture run by the native CIDR suite inside each sandbox"]
fn probe() {
    let Ok(mode) = env::var("CIDR_PROBE") else {
        return;
    };
    let ports: Vec<u16> = serde_json::from_str(&env::var("CIDR_PORTS").unwrap()).unwrap();
    let target = format!("127.0.0.1:{}", ports[0]);
    match mode.as_str() {
        "matrix" => matrix(ports.try_into().unwrap()),
        "offline" => {
            assert!(env::var_os("HTTP_PROXY").is_none());
            direct_denied(&target);
        }
        "allowed" => http(&target, 200).unwrap(),
        "denied" => http(&target, 403).unwrap(),
        "waiting" => {
            http(&target, 200).unwrap();
            let mut tunnel = open_tunnel(target.parse().unwrap(), true, false);
            let mut reply = [0];
            tunnel.write_all(b"before\n").unwrap();
            tunnel.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"1");
            wait_for_resume("");
            tunnel.write_all(b"after\n").unwrap();
            tunnel.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"2");
            drop(tunnel);
            // This process and its descendant belong to the old command.
            descendant("allowed");
            http(&target, 200).unwrap();
        }
        #[cfg(target_os = "windows")]
        "private" => {
            let temp = std::path::PathBuf::from(env::var_os("TMPDIR").unwrap());
            for key in ["TEMP", "TMP"] {
                assert_eq!(temp, std::path::PathBuf::from(env::var_os(key).unwrap()));
            }
            std::fs::write(temp.join("port"), ports[0].to_string()).unwrap();
            http(&target, 200).unwrap();
            wait_for_resume(&temp.display().to_string());
            descendant("isolated");
        }
        #[cfg(target_os = "windows")]
        "isolated" => {
            http(&target, 200).unwrap();
            for port in &ports[1..] {
                http(&format!("127.0.0.1:{port}"), 403).unwrap();
            }
            direct_denied(&target);
        }
        _ => panic!("unknown CIDR probe {mode}"),
    }
    println!("{VERIFIED}");
}

fn descendant(mode: &str) {
    let child = std::process::Command::new(env::args_os().next().unwrap())
        .args(ARGS)
        .env("CIDR_PROBE", mode)
        .output()
        .unwrap();
    assert!(child.status.success(), "{child:?}");
    assert!(String::from_utf8_lossy(&child.stdout).contains(VERIFIED));
}

fn wait_for_resume(detail: &str) {
    println!("{READY}{detail}");
    io::stdout().flush().unwrap();
    let mut resume = [0];
    io::stdin().read_exact(&mut resume).unwrap();
    assert_eq!(resume, [1]);
}

fn matrix([low, excluded, high, adjacent, unlisted, mixed]: [u16; 6]) {
    for host in ["127.0.0.1", "[::1]"] {
        for port in [low, excluded, high, adjacent, unlisted] {
            let allowed = port == low || port == high;
            let target = format!("{host}:{port}");
            http(&target, if allowed { 200 } else { 403 }).unwrap();
            let address = target.parse().unwrap();
            for socks in [false, true] {
                let tunnel = open_tunnel(address, allowed, socks);
                if allowed {
                    origin(tunnel, address);
                }
            }
        }
    }
    // localhost itself is allowed. Both loopback answers are excluded at
    // the middle port, regardless of the host's address-family preference.
    http(&format!("localhost:{low}"), 200).unwrap();
    http(&format!("localhost:{excluded}"), 403).unwrap();
    // On this port ::1 works, but the localhost snapshot also includes
    // 127.0.0.1, which is excluded. Connecting to ::1 first would be wrong.
    http(&format!("[::1]:{mixed}"), 200).unwrap();
    http(&format!("localhost:{mixed}"), 403).unwrap();
    // A Linux network namespace can assign the bridge a port already
    // in use by a host origin. Probe a different blocked port in that case.
    let blocked = if proxy_address("HTTP_PROXY").port() == excluded {
        unlisted
    } else {
        excluded
    };
    direct_denied(&format!("127.0.0.1:{blocked}"));
}

fn direct_denied(target: &str) {
    // Windows filtering can silently drop the initial SYN. The host checks
    // both that the listener responds and that no denied probe reached it.
    let deadline = if cfg!(windows) {
        Duration::from_secs(2)
    } else {
        TIMEOUT
    };
    let error = TcpStream::connect_timeout(&target.parse().unwrap(), deadline).unwrap_err();
    assert!(
        (cfg!(windows) && error.kind() == io::ErrorKind::TimedOut)
            || matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
            ),
        "unexpected direct connection failure for {target}: {error}"
    );
}

fn proxy_address(name: &str) -> SocketAddr {
    let url = env::var(name).unwrap();
    let endpoint = url.split_once("://").unwrap().1.trim_end_matches('/');
    endpoint.parse().unwrap()
}

fn proxy(name: &str) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&proxy_address(name), TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

fn headers(input: &mut impl BufRead, expected: u16, target: &str) -> io::Result<()> {
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    assert!(
        line.starts_with(&format!("HTTP/1.1 {expected} ")),
        "{target}: {line}"
    );
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            return Ok(());
        }
    }
}

fn http(target: &str, expected: u16) -> io::Result<()> {
    let mut proxy = proxy("HTTP_PROXY")?;
    write!(
        proxy,
        "GET http://{target}/probe HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )?;
    response(proxy, expected, target)
}

fn response(stream: TcpStream, expected: u16, target: &str) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    headers(&mut reader, expected, target)?;
    if expected == 200 {
        let mut marker = [0; 8];
        reader.read_exact(&mut marker)?;
        assert_eq!(&marker, b"verified", "{target}");
    }
    Ok(())
}

pub(super) fn origin(mut stream: TcpStream, target: SocketAddr) {
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "GET /probe HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    response(stream, 200, &target.to_string()).unwrap();
}

fn open_tunnel(target: SocketAddr, allow: bool, socks: bool) -> TcpStream {
    // MXC exports HTTP_PROXY and HTTPS_PROXY only. Its listener accepts
    // the same binary SOCKS5 handshake on the advertised HTTP port.
    let endpoint = if socks && env::var_os("CIDR_MXC").is_none() {
        "ALL_PROXY"
    } else {
        "HTTP_PROXY"
    };
    let mut stream = proxy(endpoint).unwrap();
    if socks {
        stream.write_all(&[5, 1, 0]).unwrap();
        let mut hello = [0; 2];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 0]);
        let mut request = vec![5, 1, 0];
        match target.ip() {
            IpAddr::V4(ip) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
        }
        request.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&request).unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..2], &[5, if allow { 0 } else { 2 }], "{target}");
    } else {
        write!(
            stream,
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
        )
        .unwrap();
        headers(
            &mut BufReader::new(&mut stream),
            if allow { 200 } else { 403 },
            &target.to_string(),
        )
        .unwrap();
    }
    stream
}
