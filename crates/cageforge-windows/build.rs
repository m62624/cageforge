// SPDX-License-Identifier: Apache-2.0

// A source checkout can bootstrap the executables without a release payload.
fn main() {
    let target = std::env::var("TARGET").expect("Cargo target");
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
