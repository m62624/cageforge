// SPDX-License-Identifier: Apache-2.0

//! Build the small in-container environment adapter with the target's Rust
//! toolchain. The facade embeds it. No system installation or download is needed.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/temp/windows_entry.rs");
    println!("cargo:rerun-if-changed=src/temp/inherited.rs");
    println!("cargo:rustc-check-cfg=cfg(windows_temp_entry)");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let target = env::var("TARGET").expect("Cargo target");
    let linker = env::var_os("RUSTC_LINKER");
    if !cfg!(windows) && target.ends_with("-msvc") && linker.is_none() {
        // docs.rs and cross-target cargo check have no Windows SDK.
        println!("cargo:warning=Set a Windows target linker to build private temp support.");
        return;
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output"));
    let mut rustc = Command::new(env::var_os("RUSTC").expect("Rust compiler"));
    if let Some(linker) = linker {
        let mut option = std::ffi::OsString::from("linker=");
        option.push(linker);
        rustc.arg("-C").arg(option);
    }
    let status = rustc
        .args([
            "--edition=2024",
            "--target",
            &target,
            "-Ctarget-feature=+crt-static",
            "-Copt-level=s",
            "-Cpanic=abort",
            "-Cstrip=symbols",
            "src/temp/windows_entry.rs",
            "-o",
        ])
        .arg(out.join("cageforge-temp.exe"))
        .status()
        .expect("build the Windows temporary directory adapter");
    assert!(
        status.success(),
        "cannot build the Windows temporary directory adapter"
    );
    println!("cargo:rustc-cfg=windows_temp_entry");
}
