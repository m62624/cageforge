// SPDX-License-Identifier: Apache-2.0

//! The native test needs a dedicated process to own waitpid(-1). Never run
//! it against a desktop socket. Use a socketpair and a loopback test bridge.

#![allow(unsafe_code)]

use super::*;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};

const CASE: &str = "hardening::display_tests::connect_is_emulated_for_every_thread_and_child";

fn check_ip_sockets(allowed: bool) {
    for family in [libc::AF_INET, libc::AF_INET6] {
        for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
            // SAFETY: no pointers. The test never connects or sends a packet.
            let fd = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
            if fd >= 0 {
                // SAFETY: socket returned a new descriptor owned by this test.
                drop(unsafe { OwnedFd::from_raw_fd(fd) });
                assert!(allowed, "unexpected IP socket {family}/{kind}");
            } else {
                let error = io::Error::last_os_error();
                assert!(
                    !allowed,
                    "positive control failed for {family}/{kind}: {error}"
                );
                assert_eq!(error.raw_os_error(), Some(libc::EPERM));
            }
        }
    }
}

fn check_proxy(endpoint: SocketAddr) {
    let other: SocketAddr = std::env::var("TEST_OTHER_PORT").unwrap().parse().unwrap();
    for target in [other, SocketAddr::from(([127, 0, 0, 2], endpoint.port()))] {
        assert_eq!(
            TcpStream::connect(target).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    for (family, kind) in [
        (libc::AF_INET, libc::SOCK_DGRAM),
        (libc::AF_INET6, libc::SOCK_STREAM),
    ] {
        // SAFETY: no pointers. Neither socket is needed by the IPv4 TCP bridge.
        let fd = unsafe { libc::socket(family, kind, 0) };
        assert_eq!(fd, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }
    let mut stream = if std::env::var("DISPLAY_TEST_STAGE").unwrap() == "command" {
        TcpStream::connect(endpoint).unwrap()
    } else {
        // Also exercise the nonblocking path through EINPROGRESS and SO_ERROR.
        TcpStream::connect_timeout(&endpoint, std::time::Duration::from_secs(5)).unwrap()
    };
    stream.set_nodelay(true).unwrap();
    stream.write_all(b"proxy").unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ok");
}

fn fixture(stage: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--ignored", "--exact", CASE, "--nocapture"])
        .env("DISPLAY_TEST_STAGE", stage);
    command
}

#[test]
#[ignore = "requires native Linux ptrace, seccomp and PIDFD_THREAD in the disposable VM"]
fn connect_is_emulated_for_every_thread_and_child() {
    match std::env::var("DISPLAY_TEST_STAGE").as_deref() {
        Ok("command" | "descendant") => {
            let path = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap())
                .join(std::env::var_os("WAYLAND_DISPLAY").unwrap());
            assert!(!path.exists());
            assert!(std::env::var_os("DISPLAY").is_none());
            assert!(std::env::var_os("WAYLAND_SOCKET").is_none());
            assert!(std::env::var_os("XAUTHORITY").is_none());
            if let Ok(address) = std::env::var("TEST_BRIDGE") {
                check_proxy(address.parse().unwrap());
            } else {
                check_ip_sockets(false);
            }
            let forbidden = std::env::var_os("TEST_OTHER_SOCKET").unwrap();
            let denied = UnixStream::connect(forbidden).unwrap_err();
            assert_eq!(denied.raw_os_error(), Some(libc::EPERM));
            // File models read/write, without the sendto denied by Offline.
            let stream = UnixStream::connect(path).unwrap();
            let mut file = File::from(OwnedFd::from(stream));
            file.write_all(b"client").unwrap();
            let mut reply = [0u8; 5];
            file.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"local");
            if std::env::var("DISPLAY_TEST_STAGE").unwrap() == "command" {
                assert!(fixture("descendant").status().unwrap().success());
            }
        }
        Ok(role @ ("server-wayland" | "server-x11")) => {
            check_ip_sockets(true);
            harden_private_server(role == "server-x11").unwrap();
            check_ip_sockets(false);
        }
        Ok(role @ ("supervisor" | "proxy-supervisor")) => {
            let exact = PathBuf::from(std::env::var_os("TEST_OTHER_SOCKET").unwrap());
            let other = UnixListener::bind(&exact).unwrap();
            other.set_nonblocking(true).unwrap();
            drop(UnixStream::connect(&exact).unwrap());
            drop(other.accept().unwrap());

            let (mut control, remote) = UnixStream::pair().unwrap();
            let (wayland, server) = UnixStream::pair().unwrap();
            DisplayGate::send(&mut control, 123, (Some(wayland), None)).unwrap();
            let mut command = fixture("command");
            command.env_remove("TEST_BRIDGE");
            let mut endpoint = None;
            let bridge = (role == "proxy-supervisor").then(|| {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let decoy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                decoy.set_nonblocking(true).unwrap();
                let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
                    unreachable!()
                };
                endpoint = Some(address);
                command
                    .env("TEST_BRIDGE", address.to_string())
                    .env("TEST_OTHER_PORT", decoy.local_addr().unwrap().to_string());
                (listener, decoy)
            });
            let gate =
                DisplayGate::receive(&mut File::from(OwnedFd::from(remote)), endpoint).unwrap();
            command
                .env("DISPLAY", ":0")
                .env("WAYLAND_SOCKET", "2")
                .env("XAUTHORITY", "/tmp/not-used")
                .env("TEST_OTHER_SOCKET", exact);
            gate.configure(&mut command);
            let filter = prepare_hardening(
                true,
                NetworkHardeningMode::PrivateDisplay {
                    x11: false,
                    proxy: endpoint.is_some(),
                },
                None,
            )
            .unwrap()
            .unwrap();
            crate::bwrap::restrict_inheritance(&mut command);
            // SAFETY: the hook is the same one used by the production helper.
            unsafe { command.pre_exec(move || prepare_traced_command(&filter)) };
            // supervise_traced_command reaps this child with waitpid.
            #[expect(clippy::zombie_processes)]
            let child = command.spawn().unwrap();
            let observed = prepare_trace_supervision(&child, None, Some(gate), false).unwrap();
            let responder = std::thread::spawn(move || {
                for _ in 0..2 {
                    if let Some((listener, decoy)) = &bridge {
                        let (mut stream, _) = listener.accept().unwrap();
                        let mut bytes = [0; 5];
                        stream.read_exact(&mut bytes).unwrap();
                        assert_eq!(&bytes, b"proxy");
                        assert_eq!(
                            decoy.accept().unwrap_err().kind(),
                            io::ErrorKind::WouldBlock
                        );
                        stream.write_all(b"ok").unwrap();
                    }
                    let mut incoming = crate::gui::receive_test_client(&server);
                    let mut message = [0u8; 6];
                    incoming.read_exact(&mut message).unwrap();
                    assert_eq!(&message, b"client");
                    incoming.write_all(b"local").unwrap();
                }
            });
            let f = std::env::current_exe().unwrap();
            assert!(File::open(&f).is_ok());
            restrict_display_supervisor().unwrap();
            assert_eq!(File::open(f).unwrap_err().raw_os_error(), Some(libc::EPERM));
            check_ip_sockets(false);
            let status =
                supervise_traced_command(observed, false, None, &mut Default::default()).unwrap();
            responder.join().unwrap();
            assert!(status.success());
            assert_eq!(
                other.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        _ => {
            check_ip_sockets(true);
            for role in ["server-wayland", "server-x11"] {
                assert!(fixture(role).status().unwrap().success());
            }
            let temp = tempfile::tempdir().unwrap();
            for role in ["supervisor", "proxy-supervisor"] {
                assert!(
                    fixture(role)
                        .env("TEST_OTHER_SOCKET", temp.path().join(role))
                        .status()
                        .unwrap()
                        .success()
                );
            }
        }
    }
}
