// SPDX-License-Identifier: Apache-2.0

fn main() {
    let target = std::env::var("TARGET").unwrap();
    println!("cargo:rustc-env=CAGEFORGE_CLI_TARGET={target}");
    let pins = format!("src/installation/legacy/{target}.txt");
    println!("cargo:rerun-if-changed=src/installation/legacy");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let data = if std::path::Path::new(&pins).exists() {
        std::fs::read(pins).expect("CLI installer digests")
    } else {
        Vec::new()
    };
    std::fs::write(out.join("legacy.txt"), data).expect("stage CLI installer digests");
    println!("cargo:rerun-if-changed=wix/main.wxs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // The MSI family and component key belong to the WiX source. Never pin
    // a release's ProductCode or infer ownership from Program Files.
    let template = include_str!("wix/main.wxs");
    for (name, marker) in [
        ("UPGRADE", "UpgradeCode='"),
        ("CLI", "<Component Id='binary0' Guid='"),
    ] {
        let (_, tail) = template.split_once(marker).expect("WiX registration");
        let (guid, _) = tail.split_once('\'').expect("WiX GUID");
        assert_eq!(guid.len(), 36, "expected a stable WiX GUID");
        println!("cargo:rustc-env=CAGEFORGE_MSI_{name}={{{guid}}}");
    }

    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-env-changed=RC_PATH");
        winresource::WindowsResource::new()
            .set("OriginalFilename", "cageforge-cli.exe")
            .compile_for("cageforge-cli")
            .expect("embed the CLI version before packaging");
    }
}
