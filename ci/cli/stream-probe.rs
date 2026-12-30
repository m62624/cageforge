// SPDX-License-Identifier: Apache-2.0

//! Exercise standard handles from inside the sandbox. No network, terminal
//! drivers or shell commands are needed to generate the byte patterns.

use std::io::{self, Read, Write};
use std::process::{Command, ExitCode, Stdio};

const COUNT: usize = 300_000;

fn main() -> io::Result<ExitCode> {
    let mut args = std::env::args();
    let program = args.next().unwrap();
    let mode = args.next().unwrap();
    match mode.as_str() {
        "mark" => {
            std::fs::write("out/started", b"yes")?;
            return Ok(ExitCode::from(7));
        }
        "echo" => {
            let mut bytes = Vec::new();
            io::stdin().read_to_end(&mut bytes)?;
            io::stdout().write_all(b"out:")?;
            io::stdout().write_all(&bytes)?;
            io::stderr().write_all(b"err")?;
            return Ok(ExitCode::from(args.next().unwrap().parse::<u8>().unwrap()));
        }
        "duplex" => {
            // Fill both pipes before reading even the first input byte.
            let error = std::thread::spawn(|| io::stderr().write_all(&b"e\xFE\n\0".repeat(COUNT)));
            io::stdout().write_all(&b"o\xFF\0\r\n".repeat(COUNT))?;
            error.join().unwrap()?;
            let mut bytes = Vec::new();
            io::stdin().read_to_end(&mut bytes)?;
            assert_eq!(bytes, b"i\xFF\xFE\r\n\0".repeat(COUNT));
            io::stdout().write_all(b"eof")?;
        }
        "early" => io::stdout().write_all(b"done")?,
        "flood" => {
            io::stderr().write_all(b"ready")?;
            while io::stdout().write_all(&[b'x'; 16 * 1024]).is_ok() {}
            // Closing the destination must cancel even a child that
            // ignores the resulting failed write and stays alive.
            std::thread::park_timeout(std::time::Duration::from_secs(120));
        }
        "descendant" => {
            let mut child = Command::new(program)
                .arg("hold")
                .stderr(Stdio::piped())
                .spawn()?;
            let mut ready = [0; 5];
            child.stderr.take().unwrap().read_exact(&mut ready)?;
            assert_eq!(&ready, b"ready");
            // The descendant still holds stdout open when the root exits.
        }
        "hold" => {
            io::stdout().write_all(b"held")?;
            io::stdout().flush()?;
            io::stderr().write_all(b"ready")?;
            std::thread::park_timeout(std::time::Duration::from_secs(120));
        }
        _ => panic!("unknown fixture mode"),
    }
    Ok(ExitCode::SUCCESS)
}
