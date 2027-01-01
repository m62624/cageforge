// SPDX-License-Identifier: Apache-2.0

//! Child process for binding tests that need a bounded wait or an exact stdin EOF.

use std::io::{self, Read, Write};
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
        Some("stdin-probe") => {
            let mut line = String::new();
            match io::stdin().read_line(&mut line).expect("read test input") {
                0 => println!("eof"),
                _ if line.trim_end() == "host" => println!("host"),
                _ => return ExitCode::from(8),
            }
            eprintln!("probe-error");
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
        Some("argv") => {
            for arg in args {
                io::stdout().write_all(arg.as_bytes()).unwrap();
                io::stdout().write_all(&[0]).unwrap();
            }
            ExitCode::SUCCESS
        }
        Some("streams") => {
            let n: usize = args.next().unwrap().parse().unwrap();
            let worker = std::thread::spawn(move || io::stderr().write_all(&vec![0xfe; n]));
            io::stdout().write_all(&vec![0xff; n]).unwrap();
            worker.join().unwrap().unwrap();
            ExitCode::SUCCESS
        }
        #[cfg(target_os = "windows")]
        Some("private-temp") => {
            let data = std::env::temp_dir();
            for key in ["TEMP", "TMP", "TMPDIR"] {
                assert_eq!(data, std::path::Path::new(&std::env::var_os(key).unwrap()));
            }
            std::fs::File::create_new(data.join("marker"))
                .unwrap()
                .write_all(b"inherited")
                .unwrap();
            ExitCode::from(37)
        }
        Some("env") => match std::env::var(args.next().unwrap()) {
            Ok(value) => {
                io::stdout().write_all(value.as_bytes()).unwrap();
                ExitCode::SUCCESS
            }
            Err(_) => ExitCode::from(7),
        },
        Some("read") => match std::fs::read(args.next().unwrap()) {
            Ok(data) => {
                io::stdout().write_all(&data).unwrap();
                ExitCode::SUCCESS
            }
            Err(_) => ExitCode::from(7),
        },
        Some("read-after-stdin") => {
            io::stdout().write_all(b"R").unwrap();
            io::stdout().flush().unwrap();
            io::stdin().read_exact(&mut [0]).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("read")
                .arg(args.next().unwrap())
                .status()
                .unwrap();
            ExitCode::from(u8::try_from(status.code().unwrap()).unwrap())
        }
        _ => panic!("unknown fixture operation"),
    }
}
