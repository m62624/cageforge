// SPDX-License-Identifier: Apache-2.0

//! Exercise standard handles from inside the sandbox. No network, terminal
//! drivers or shell commands are needed to generate the byte patterns.

use std::io::{self, Read, Write};
use std::process::{Command, ExitCode, Stdio};

const COUNT: usize = 300_000;

#[cfg(target_os = "windows")]
fn check_temp(mode: &str) -> io::Result<()> {
    use std::{env, fs, path::Path};

    let temp = env::temp_dir();
    if mode == "private" {
        for key in ["TEMP", "TMP", "TMPDIR"] {
            assert_eq!(temp, Path::new(&env::var_os(key).unwrap()));
        }
        assert!(temp.ends_with("data"));
        assert!(
            temp.parent()
                .unwrap()
                .parent()
                .unwrap()
                .ends_with("Cageforge-Temp")
        );
        let marker = temp.join("probe.tmp");
        fs::write(&marker, b"private")?;
        assert_eq!(fs::read(marker)?, b"private");
    } else {
        assert_eq!(mode, "disabled");
        assert!(!temp.iter().any(|part| part == "Cageforge-Temp"));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn raw_command_line() -> Vec<u8> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCommandLineW() -> *const u16;
    }

    let mut bytes = Vec::new();
    // SAFETY: Windows owns the NUL-terminated UTF-16 buffer for the process lifetime.
    unsafe {
        let mut ptr = GetCommandLineW();
        assert!(!ptr.is_null());
        while *ptr != 0 {
            bytes.extend_from_slice(&(*ptr).to_le_bytes());
            ptr = ptr.add(1);
        }
    }
    bytes
}

fn main() -> io::Result<ExitCode> {
    let mut args = std::env::args();
    let program = args.next().unwrap();
    let mode = args.next().unwrap();
    match mode.as_str() {
        #[cfg(target_os = "windows")]
        "matrix" => {
            check_temp(&args.next().unwrap())?;
            let mut input = Vec::new();
            io::stdin().read_to_end(&mut input)?;
            let expected: &[u8] = match args.next().unwrap().as_str() {
                "empty" => b"",
                "bytes" => b"input:\0\xff\xfe\r\n",
                _ => panic!("unknown input"),
            };
            assert_eq!(input, expected);
            let mut out = io::stdout().lock();
            out.write_all(b"out:\0\xff")?;
            out.write_all(&input)?;
            out.flush()?;
            io::stderr().write_all(b"err:\0\xfe")?;
            return Ok(ExitCode::from(7));
        }
        #[cfg(target_os = "windows")]
        "arguments" => {
            check_temp("private")?;
            assert_eq!(
                args.collect::<Vec<_>>(),
                [
                    "",
                    "two words",
                    "a\"b",
                    "ends with \\",
                    "Привет",
                    "a\tb",
                    "a&b"
                ]
            );
            let mut input = Vec::new();
            io::stdin().read_to_end(&mut input)?;
            assert!(input.is_empty());
            let mut out = io::stdout().lock();
            out.write_all(&raw_command_line())?;
            out.flush()?;
            io::stderr().write_all(b"err")?;
            return Ok(ExitCode::from(7));
        }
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
