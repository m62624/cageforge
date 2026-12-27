// SPDX-License-Identifier: Apache-2.0

//! Regenerates the committed Python extension stub.

use std::path::Path;

fn main() -> pyo3_stub_gen::Result<()> {
    _cageforge::stub_info()?.generate()?;
    let generated = Path::new("python/cageforge/_cageforge").join("__init__.pyi");
    let target = Path::new("python/cageforge/_cageforge.pyi");
    if generated.is_file() {
        std::fs::rename(&generated, target)?;
        std::fs::remove_dir("python/cageforge/_cageforge")?;
    }
    let stub = std::fs::read_to_string(target)?;
    let stub = stub
        .replace("builtins.CageforgeError", "CageforgeError")
        .replace(
            "builtins.CageforgePermissionError",
            "CageforgePermissionError",
        )
        .replace("builtins.CageforgeStoreError", "CageforgeStoreError")
        .replace("os.PathLike", "os.PathLike[str]");
    // PyO3 exception attributes are assigned dynamically. Keep shared fields
    // on the base class, including failures without an attached native report.
    let mut stub = stub;
    let common = [
        "diagnostic_json",
        "code",
        "category",
        "stage",
        "field",
        "hint",
    ];
    let source = [
        "config_path",
        "profile",
        "platform",
        "command",
        "line",
        "column",
    ];
    for (class, attributes) in [
        ("class CageforgeError(builtins.Exception):", &common),
        (
            "class CageforgeConfigurationError(CageforgeError):",
            &source,
        ),
        ("class CageforgeLaunchError(CageforgeError):", &source),
    ] {
        let class_start = stub.find(class).expect("generated exception class");
        let offset = class_start
            + stub[class_start..]
                .find("    ...")
                .expect("empty exception class");
        let mut fields = String::new();
        for attr in attributes {
            let ty = if matches!(*attr, "line" | "column") {
                "int"
            } else {
                "str"
            };
            fields.push_str(&format!("    {attr}: typing.Optional[builtins.{ty}]\n"));
        }
        stub.replace_range(offset..offset + "    ...".len(), fields.trim_end());
    }
    // PyO3 exposes these constants on a native class. It has no Enum.name or Enum.value.
    let mut stub = stub
        .replace(
            "class OwnerDirectoryPolicy(enum.Enum):",
            "class OwnerDirectoryPolicy:",
        )
        .replace(
            "EXCLUSIVE_WRITE = ...",
            "EXCLUSIVE_WRITE: typing.ClassVar[OwnerDirectoryPolicy]",
        )
        .replace(
            "EXCLUSIVE_ACCESS = ...",
            "EXCLUSIVE_ACCESS: typing.ClassVar[OwnerDirectoryPolicy]",
        );
    if !stub.contains("enum.") {
        stub = stub.replace("import enum\n", "");
    }
    // The generator indents even the empty lines between docstring paragraphs.
    let stub = stub
        .lines()
        .map(|line| if line.trim().is_empty() { "" } else { line })
        .collect::<Vec<_>>()
        .join("\n");
    let stub = format!("{}\n", stub.trim_end());
    std::fs::write(target, stub)?;
    println!("wrote {}", target.display());
    Ok(())
}
