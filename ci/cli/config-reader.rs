// SPDX-License-Identifier: Apache-2.0

//! Service fixture for the native startup diagnostic suites.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::process::ExitCode;

#[cfg(windows)]
fn job_members() -> Vec<usize> {
    use std::ffi::c_void;
    // JobObjectBasicProcessIdList contains two DWORD counts followed by pointer-sized IDs.
    #[repr(C)]
    struct ProcessList {
        assigned: u32,
        count: u32,
        ids: [usize; 64],
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryInformationJobObject(
            job: *mut c_void,
            class: i32,
            output: *mut ProcessList,
            size: u32,
            written: *mut u32,
        ) -> i32;
    }
    let mut list = ProcessList {
        assigned: 0,
        count: 0,
        ids: [0; 64],
    };
    let result = unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            3,
            &mut list,
            size_of::<ProcessList>() as u32,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        result,
        0,
        "query fixture job: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(list.assigned, list.count);
    list.ids[..list.count as usize].to_vec()
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let config = args.next().expect("fixture mode or config path");
    #[cfg(target_os = "linux")]
    if config == "--child-open" {
        let path = args.next().expect("child probe path");
        assert_eq!(File::open(path).unwrap_err().kind(), ErrorKind::NotFound);
        return ExitCode::SUCCESS;
    }
    if config == "--live-trace" {
        let path = args.next().expect("file to probe");
        #[cfg(target_os = "linux")]
        {
            let child_path = std::path::Path::new(&path).with_file_name("child-only-missing.ini");
            let status = std::process::Command::new(std::env::args_os().next().unwrap())
                .arg("--child-open")
                .arg(child_path)
                .status()
                .expect("spawn file-opening descendant");
            assert!(status.success());
        }
        for i in 0..256 {
            let _ = File::open(&path);
            if i % 8 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        if let Some(endpoint) = args.next() {
            std::net::TcpStream::connect(endpoint).expect("live TCP probe");
        }
        let mut line = String::new();
        io::stdin().read_line(&mut line).expect("wait for release");
        return ExitCode::from(7);
    }
    #[cfg(windows)]
    if config == "--held-child" {
        File::open("child.ini").expect("child file is readable");
        let mut release = String::new();
        io::stdin().read_line(&mut release).unwrap();
        return ExitCode::SUCCESS;
    }
    #[cfg(windows)]
    if config == "--isolated-read" {
        use std::io::Write;
        let own = args.next().expect("allowed file");
        let expected = args.next().expect("file contents and exit code");
        assert_eq!(std::fs::read_to_string(own).unwrap(), expected);
        for denied in args {
            let error = File::open(denied).expect_err("foreign file was readable");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--held-child")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn held file reader");
        print!("{} {}", std::process::id(), child.id());
        for pid in job_members() {
            print!(" {pid}");
        }
        println!();
        io::stdout().flush().unwrap();
        let mut line = String::new();
        io::stdin().read_line(&mut line).unwrap();
        assert_eq!(line.trim_end(), "release");
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        return ExitCode::from(expected.parse::<u8>().unwrap());
    }
    if config == "--stdio" {
        let mut input = String::new();
        io::stdin().read_line(&mut input).expect("child stdin");
        assert_eq!(input.trim_end(), "stdio fixture");
        println!("\x1b[35mchild stdout\x1b[0m");
        eprintln!("\x1b[34mchild stderr\x1b[0m");
        return ExitCode::from(7);
    }
    if config == "--offline" {
        let endpoint = args.next().expect("fixture endpoint");
        assert!(std::net::TcpStream::connect(endpoint).is_err());
        return ExitCode::SUCCESS;
    }
    if config == "--repeat-open" {
        let path = args.next().expect("fixture path");
        for _ in 0..250 {
            let error = File::open(&path).expect_err("missing fixture path");
            assert_eq!(error.kind(), ErrorKind::NotFound);
        }
        return ExitCode::from(7);
    }
    if config == "--loopback" {
        use std::net::{TcpStream, UdpSocket};
        let endpoints: Vec<_> = args.collect();
        TcpStream::connect(&endpoints[0]).expect("live fixture listener");
        let error = TcpStream::connect(&endpoints[1]).expect_err("reserved non-listening port");
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        let socket = UdpSocket::bind("127.0.0.1:0").expect("UDP fixture");
        socket
            .send_to(b"ok", &endpoints[2])
            .expect("send fixture datagram");
        return ExitCode::SUCCESS;
    }
    if config == "--connect" {
        let recover = args.next().as_deref() == Some("optional");
        let host = args
            .next()
            .expect("test address")
            .parse::<std::net::Ipv4Addr>()
            .unwrap();
        for port in args {
            let port: u16 = port.parse().expect("test port");
            let error = std::net::TcpStream::connect_timeout(
                &(host, port).into(),
                std::time::Duration::from_secs(3),
            )
            .expect_err("sandbox connection unexpectedly succeeded");
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::TimedOut
                ),
                "unexpected connection error: {error}"
            );
        }
        eprintln!("connect denied");
        return if recover {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let recover = args.next().as_deref() == Some("optional");
    if args.next().as_deref() == Some("--report-pid") {
        println!("fixture-pid={}", std::process::id());
    }
    match File::open(config).and_then(|mut file| file.read_exact(&mut [0])) {
        Ok(()) => {
            println!("ready");
            ExitCode::SUCCESS
        }
        Err(error) => {
            let message = match error.kind() {
                ErrorKind::NotFound => "конфигурация отсутствует",
                ErrorKind::PermissionDenied => "доступ к конфигурации запрещён",
                _ => "ошибка чтения конфигурации",
            };
            eprintln!("{message}");
            if recover {
                println!("ready");
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
