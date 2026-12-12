// SPDX-License-Identifier: Apache-2.0

//! Child process for binding tests that need a bounded wait or an exact stdin EOF.

use std::io::{self, Read};
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("sleep") => {
            let seconds = args
                .next()
                .expect("sleep duration")
                .parse()
                .expect("seconds");
            std::thread::sleep(Duration::from_secs(seconds));
            ExitCode::SUCCESS
        }
        Some("stdin-eof") => {
            let mut bytes = Vec::new();
            io::stdin()
                .read_to_end(&mut bytes)
                .expect("read stdin to EOF");
            if bytes == b"eof" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(7)
            }
        }
        _ => panic!("expected sleep or stdin-eof"),
    }
}
