// SPDX-License-Identifier: Apache-2.0

//! Service fixture for the native startup diagnostic suites.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let config = args.next().expect("fixture mode or config path");
    if config == "--stdio" {
        let mut input = String::new();
        io::stdin().read_line(&mut input).expect("child stdin");
        assert_eq!(input.trim_end(), "stdio fixture");
        println!("\x1b[35mchild stdout\x1b[0m");
        eprintln!("\x1b[34mchild stderr\x1b[0m");
        return ExitCode::from(7);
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
