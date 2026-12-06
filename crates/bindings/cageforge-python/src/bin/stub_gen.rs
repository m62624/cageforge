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
    let stub = stub.replace(
        "    ...\n\nclass CageforgeError(builtins.Exception):",
        "    code: builtins.str\n    category: typing.Optional[builtins.str]\n    hint: typing.Optional[builtins.str]\n    config_path: typing.Optional[builtins.str]\n    profile: typing.Optional[builtins.str]\n    platform: typing.Optional[builtins.str]\n    field: typing.Optional[builtins.str]\n    command: typing.Optional[builtins.str]\n    line: typing.Optional[builtins.int]\n    column: typing.Optional[builtins.int]\n\nclass CageforgeError(builtins.Exception):",
        );
    let stub = stub.replace(
        "class CageforgeLaunchError(CageforgeError):\n    r\"\"\"\n    The native sandbox process could not be launched.\n    \"\"\"\n    ...",
        "class CageforgeLaunchError(CageforgeError):\n    r\"\"\"\n    The native sandbox process could not be launched.\n    \"\"\"\n    code: builtins.str\n    category: typing.Optional[builtins.str]\n    hint: typing.Optional[builtins.str]\n    config_path: typing.Optional[builtins.str]\n    profile: typing.Optional[builtins.str]\n    platform: typing.Optional[builtins.str]\n    field: typing.Optional[builtins.str]\n    command: typing.Optional[builtins.str]\n    line: typing.Optional[builtins.int]\n    column: typing.Optional[builtins.int]\n\n    ...",
    );
    let stub = stub.replace(
        "class CageforgeError(builtins.Exception):\n    r\"\"\"\n    Base class for errors raised by Cageforge.\n    \"\"\"\n    ...",
        "class CageforgeError(builtins.Exception):\n    r\"\"\"\n    Base class for errors raised by Cageforge.\n    \"\"\"\n    diagnostic_json: typing.Optional[builtins.str]",
    );
    let stub = format!("{}\n", stub.trim_end());
    std::fs::write(target, stub)?;
    println!("wrote {}", target.display());
    Ok(())
}
