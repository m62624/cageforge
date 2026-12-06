// SPDX-License-Identifier: Apache-2.0

//! Service fixture for the native startup diagnostic suites.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let config = args.next().expect("config path");
    let recover = args.next().as_deref() == Some("optional");
    if let Some(identity_file) = args.next() {
        std::fs::write(identity_file, std::process::id().to_string()).expect("fixture PID");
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
