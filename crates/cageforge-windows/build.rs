// SPDX-License-Identifier: Apache-2.0

// A source checkout can bootstrap the executables without a release payload.
fn main() {
    let target = std::env::var("TARGET").expect("Cargo target");
    println!("cargo:rustc-env=CAGEFORGE_TARGET={target}");
    println!("cargo:rustc-check-cfg=cfg(native_assets)");
    println!("cargo:rerun-if-changed=native-assets");
    if std::path::Path::new("native-assets")
        .join(target)
        .join("manifest.json")
        .is_file()
    {
        println!("cargo:rustc-cfg=native_assets");
    }
}
