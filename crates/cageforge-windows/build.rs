// SPDX-License-Identifier: Apache-2.0

// A source checkout can bootstrap the executables without a release payload.
fn main() {
    let target = std::env::var("TARGET").expect("Cargo target");
    #[cfg(target_os = "windows")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-env-changed=RC_PATH");
        for binary in [
            "cageforge-windows-setup",
            "cageforge-windows-command-runner",
        ] {
            winresource::WindowsResource::new()
                .set("OriginalFilename", &format!("{binary}.exe"))
                .set("FileDescription", binary)
                .compile_for(binary)
                .expect("embed the helper version before computing its release hash");
        }
    }

    println!("cargo:rustc-env=CAGEFORGE_TARGET={target}");
    println!("cargo:rustc-check-cfg=cfg(native_assets)");
    // A source distribution and a staged checkout can share a Cargo target
    // directory. Track this package's absolute input even when it is missing.
    let manifest = std::path::PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("Cargo manifest directory"),
    )
    .join("native-assets")
    .join(target)
    .join("manifest.json");
    println!("cargo:rerun-if-changed={}", manifest.display());
    if manifest.is_file() {
        println!("cargo:rustc-cfg=native_assets");
    }
}
