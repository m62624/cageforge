// SPDX-License-Identifier: Apache-2.0

//! Run only with a disposable desktop and prepared native helpers. The client
//! speaks to its own private display and does not create a host window. Input
//! pipes order the probes. The test driver supplies an outer hang timeout.

use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use std::{env, fs};

use cageforge::{
    Access, Cageforge, Child, ChildCompletion, Command, DomainAccess, GrantAuthority, LinuxGuiMode,
    Output, PermissionMode, PermissionScope, RunError, Sandbox, StdioMode, Temp,
};

const PROBE: [&str; 4] = ["--ignored", "--exact", "linux_gui::client", "--nocapture"];
const READY: &str = "display connected ";
const DONE: &str = "display rechecked";
const RUNTIME: &str = "/dev/.cageforge-runtime/display";

#[test]
#[ignore = "requires a disposable desktop and CAGEFORGE_TEST_PRIVATE_DISPLAY"]
fn private_displays_follow_the_command_lifetime() {
    let mode = match env::var("CAGEFORGE_TEST_PRIVATE_DISPLAY").as_deref() {
        Ok("auto") => LinuxGuiMode::Auto,
        Ok("wayland") => LinuxGuiMode::Wayland,
        Ok("x11") => LinuxGuiMode::X11,
        _ => panic!("select wayland, x11 or auto (both services) on a disposable desktop"),
    };
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    fs::create_dir(&project).unwrap();
    let executable = project.join("client");
    fs::copy(env::current_exe().unwrap(), &executable).unwrap();
    fs::write(project.join("control"), "control").unwrap();
    let report = root.path().join("report");
    fs::write(&report, "approved").unwrap();
    let sandbox = Sandbox::builder()
        .current_dir(&project)
        .path(&project, Access::Read)
        .approval(PermissionMode::OnDemand)
        .linux_gui(mode)
        .temp(Temp::Private)
        .build()
        .unwrap();
    let first = sandbox.start().unwrap();
    let other = sandbox.start().unwrap();
    let launch = |command: Command, granted: bool| {
        waiting_client(
            command
                .args(PROBE)
                .env("TEST_DISPLAY_MODE", mode.as_str())
                .env("TEST_DISPLAY_REPORT", &report)
                .env("TEST_DISPLAY_ACCESS", if granted { "yes" } else { "no" }),
        )
    };
    let (before, a) = launch(first.command(&executable), false);
    let (sibling, b) = launch(other.command(&executable), false);
    let change = first.request().path(&report, Access::Read).build().unwrap();
    let host = GrantAuthority::new();
    first
        .apply(host.approve(&change, PermissionScope::Session).unwrap())
        .unwrap();
    assert_eq!(first.linux_gui().unwrap(), mode);
    let (mut after, c) = launch(first.command(&executable), true);
    let (once, d) = launch(
        Cageforge::command(&executable)
            .linux_gui(mode)
            .path(&project, Access::Read)
            .current_dir(&project)
            .temp(Temp::Disabled),
        false,
    );
    // All four private tmpfs mounts are live. Their device IDs must be
    // distinct, even if two random display numbers happen to coincide.
    let mut devices = [a, b, c, d];
    devices.sort_unstable();
    assert!(devices.windows(2).all(|pair| pair[0] != pair[1]));
    finish(once);

    // Keep the two offline sessions and their original displays alive while
    // the first session briefly grants one TCP destination for new commands.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = listener.local_addr().unwrap().to_string();
    let grant = first
        .request()
        .net(&target, DomainAccess::Allow)
        .build()
        .unwrap();
    first
        .apply(host.approve(&grant, PermissionScope::Session).unwrap())
        .unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut lines = BufReader::new(&socket).lines();
            assert_eq!(lines.next().unwrap().unwrap(), "GET / HTTP/1.1");
            while !lines.next().unwrap().unwrap().is_empty() {}
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        }
    });
    let (online, _) = launch(
        first
            .command(&executable)
            .env("TEST_DISPLAY_TARGET", &target),
        true,
    );
    let revoke = first.request().offline().build().unwrap();
    first
        .apply(host.approve(&revoke, PermissionScope::Session).unwrap())
        .unwrap();
    // The old command's descendant still has its private bridge. A new
    // command must have neither the endpoint nor a usable TCP socket.
    finish(online);
    server.join().unwrap();
    let (offline, _) = launch(first.command(&executable), true);
    finish(offline);
    assert!(matches!(
        first.close(Duration::ZERO),
        Err(RunError::CloseTimeout)
    ));
    // A new descendant of the old command must still be offline and unable
    // to read the report. The new command sees the grant at its first probe.
    finish(before);
    first.shutdown().unwrap();
    assert_eq!(after.wait().unwrap(), ChildCompletion::Terminated);
    assert!(first.is_idle().unwrap());
    finish(sibling);
    other.close(Duration::from_secs(30)).unwrap();
    drop(after);

    no_surfaces(&sandbox, &executable, &report);
}

fn no_surfaces(sandbox: &Sandbox, executable: &Path, report: &Path) {
    enum End {
        Eof,
        Kill,
        Timeout,
    }
    let hidden = sandbox.start().unwrap();
    let mode = hidden.linux_gui().unwrap();
    let command = || {
        hidden
            .command(executable)
            .args(PROBE)
            .env("TEST_DISPLAY_MODE", mode.as_str())
            .env("TEST_DISPLAY_REPORT", report)
            .env("TEST_DISPLAY_ACCESS", "no")
            .env("TEST_DISPLAY_EOF", "37")
    };
    // The first command also prepares reusable session resources. Verify
    // descriptor stability only once those resources have been acquired.
    let warm = command().output().unwrap();
    assert_eq!(warm.status.code(), Some(37));
    let baseline = descriptor_count();
    for end in [End::Eof, End::Kill, End::Timeout, End::Eof] {
        let request = match end {
            End::Timeout => command().timeout(Duration::from_secs(2)),
            _ => command(),
        };
        let (mut child, _) = waiting_client(request);
        // The client spoke to the display but has no mapped surfaces.
        let pids = observed_processes();
        assert!(pids.contains(&child.id()));
        assert!(pids.len() >= if mode == LinuxGuiMode::Auto { 4 } else { 3 });
        assert_eq!(child.try_wait().unwrap(), None);
        match end {
            End::Eof => {
                let output = Output::capture(child).unwrap();
                assert_eq!(output.status.code(), Some(37));
                assert_eq!(output.stderr, b"private display stdin closed\n");
            }
            End::Kill => {
                child.kill().unwrap();
                assert_eq!(child.wait().unwrap(), ChildCompletion::Terminated);
                drop(child);
            }
            End::Timeout => {
                // Retain the input pipe across wait. Only the deadline can
                // stop the command, regardless of scheduling.
                let _input = child.take_stdin().unwrap();
                let error = child.wait().unwrap_err();
                assert_eq!(
                    cageforge::native_diagnostic_report(&error).code,
                    "linux_process_timed_out"
                );
                drop(child);
            }
        }
        assert!(hidden.is_idle().unwrap());
        for pid in pids {
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "unreaped display process {pid}"
            );
        }
        assert_eq!(descriptor_count(), baseline);
    }
    hidden.close(Duration::ZERO).unwrap();
}

fn descriptor_count() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}

// The supervisor owns a pidfd for each display process and command. Keep
// only process IDs. Reading the desktop environment or command line could
// expose private values and cannot establish that a process was reaped.
fn observed_processes() -> BTreeSet<u32> {
    fs::read_dir("/proc/self/fdinfo")
        .unwrap()
        .filter_map(|entry| {
            let info = fs::read_to_string(entry.unwrap().path()).unwrap();
            info.lines()
                .find_map(|line| line.strip_prefix("Pid:")?.trim().parse().ok())
        })
        .collect()
}

fn waiting_client(command: Command) -> (Child, u64) {
    let mut child = command
        .stdin(StdioMode::Pipe)
        .stdout(StdioMode::Pipe)
        .stderr(StdioMode::Pipe)
        .spawn()
        .unwrap();
    for line in BufReader::new(child.stdout().unwrap()).lines() {
        let line = line.unwrap();
        if let Some((_, id)) = line.split_once(READY) {
            let device = id.parse().unwrap();
            return (child, device);
        }
    }
    let failure = Output::capture(child).unwrap();
    panic!(
        "display handshake failed with {:?}\n{}",
        failure.status,
        String::from_utf8_lossy(&failure.stderr)
    );
}

fn finish(mut child: Child) {
    child.stdin().unwrap().write_all(&[1]).unwrap();
    let output = Output::capture(child).unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains(DONE),
        "{:?}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "child of the private display lifetime suite"]
fn client() {
    let Ok(mode) = env::var("TEST_DISPLAY_MODE") else {
        return;
    };
    assert_eq!(env::var("XDG_RUNTIME_DIR").as_deref(), Ok(RUNTIME));
    let descendant = env::var_os("TEST_DISPLAY_CHILD").is_some();
    let runtime = fs::metadata(RUNTIME).unwrap().dev();
    assert_eq!(fs::read("control").unwrap(), b"control");
    let report = fs::read(env::var_os("TEST_DISPLAY_REPORT").unwrap());
    if env::var("TEST_DISPLAY_ACCESS").unwrap() == "yes" {
        assert_eq!(report.unwrap(), b"approved");
    } else {
        assert!(report.is_err());
    }
    assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
    if let Ok(target) = env::var("TEST_DISPLAY_TARGET") {
        let proxy = env::var("HTTP_PROXY").unwrap();
        let mut stream = TcpStream::connect(proxy.strip_prefix("http://").unwrap()).unwrap();
        write!(
            stream,
            "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200") && response.ends_with("ok"),
            "{response}"
        );
    } else {
        assert!(env::var_os("HTTP_PROXY").is_none());
        assert_eq!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, 80))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    }
    if mode != "x11" {
        wayland();
    } else {
        assert!(env::var_os("WAYLAND_DISPLAY").is_none());
    }
    if mode != "wayland" {
        x11(descendant);
    } else {
        assert!(env::var_os("DISPLAY").is_none());
        assert!(env::var_os("XAUTHORITY").is_none());
    }
    if descendant {
        assert_eq!(env::var("TEST_DISPLAY_CHILD").unwrap(), runtime.to_string());
    } else {
        println!("{READY}{runtime}");
        io::stdout().flush().unwrap();
        let mut signal = [0];
        if env::var_os("TEST_DISPLAY_EOF").is_some() {
            assert_eq!(io::stdin().read(&mut signal).unwrap(), 0);
            eprintln!("private display stdin closed");
            std::process::exit(37);
        }
        io::stdin().read_exact(&mut signal).unwrap();
        assert_eq!(signal, [1]);
        let child = std::process::Command::new(env::args_os().next().unwrap())
            .args(PROBE)
            .env("TEST_DISPLAY_CHILD", runtime.to_string())
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        assert!(String::from_utf8_lossy(&child.stdout).contains(DONE));
    }
    println!("{DONE}");
}

// Use read/write on the connected stream. Ordinary offline policy blocks
// sendto, which some Rust versions use even with no destination address.
fn connect_display(path: &Path) -> fs::File {
    fs::File::from(OwnedFd::from(UnixStream::connect(path).unwrap()))
}

fn wayland() {
    let name = env::var("WAYLAND_DISPLAY").unwrap();
    name.strip_prefix("wayland-")
        .unwrap()
        .parse::<u32>()
        .unwrap();
    let mut socket = connect_display(&Path::new(RUNTIME).join(name));
    // wl_display.sync(new_id 2), then wl_callback.done.
    for word in [1u32, 12 << 16, 2] {
        socket.write_all(&word.to_ne_bytes()).unwrap();
    }
    let mut response = [0; 12];
    socket.read_exact(&mut response).unwrap();
    assert_eq!(&response[..4], &2u32.to_ne_bytes());
    assert_eq!(&response[4..8], &(12u32 << 16).to_ne_bytes());
}

fn x11(descendant: bool) {
    let display = env::var("DISPLAY").unwrap();
    let number = display.strip_prefix(':').unwrap().parse::<u32>().unwrap();
    let path = format!("/tmp/.X11-unix/X{number}");
    let auth = Path::new(RUNTIME).join("Xauthority");
    assert_eq!(env::var_os("XAUTHORITY").unwrap(), auth);
    let record = fs::read(auth).unwrap();
    let mut cookie: [u8; 16] = record[record.len() - 16..].try_into().unwrap();
    let mut socket = x11_connect(&path, &cookie, true);
    // An atom persists on one private X server, across client connections.
    // The same name must start out absent on each other command's server.
    assert_eq!(lookup_atom(&mut socket, true) != 0, descendant);
    assert_ne!(lookup_atom(&mut socket, false), 0);
    if !descendant {
        cookie[0] ^= 1;
        x11_connect(&path, &cookie, false);
    }
}

fn x11_connect(path: &str, cookie: &[u8; 16], expected: bool) -> fs::File {
    let mut socket = connect_display(Path::new(path));
    socket
        .write_all(&[b'l', 0, 11, 0, 0, 0, 18, 0, 16, 0, 0, 0])
        .unwrap();
    socket.write_all(b"MIT-MAGIC-COOKIE-1\0\0").unwrap();
    socket.write_all(cookie).unwrap();
    let mut setup = [0; 8];
    socket.read_exact(&mut setup).unwrap();
    assert_eq!(setup[0], u8::from(expected));
    let words = u16::from_le_bytes([setup[6], setup[7]]);
    let mut payload = vec![0; usize::from(words) * 4];
    socket.read_exact(&mut payload).unwrap();
    socket
}

fn lookup_atom(socket: &mut fs::File, only_if_exists: bool) -> u32 {
    let name = b"CAGEFORGE_PRIVATE_ATOM_0";
    socket
        .write_all(&[16, u8::from(only_if_exists), 8, 0, 24, 0, 0, 0])
        .unwrap();
    socket.write_all(name).unwrap();
    let mut reply = [0; 32];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 1);
    u32::from_le_bytes(reply[8..12].try_into().unwrap())
}
