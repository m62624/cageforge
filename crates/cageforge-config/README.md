> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-config

Read trusted TOML files for [Cageforge](https://github.com/m62624/cageforge).
Resolve a profile to inspect its permissions, command and gateway settings.
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to run the [log example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).

## Find the default profile

The parser accepts a policy without a command. A host can supply the program later.

```rust
use cageforge_config::{Config, ConfigError};

fn main() -> Result<(), ConfigError> {
    let config = Config::from_toml(r#"
        default_profile = "report"
        [profiles.report.network]
        mode = "disabled"
    "#)?;
    assert_eq!(config.default_profile_name(), Some("report"));
    assert!(config.resolve_default()?.command().is_none());
    Ok(())
}
```

## Check the program for each system

Save [log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml) in your working directory.
Use [cageforge-permissions](https://crates.io/crates/cageforge-permissions) for `PlatformId`.
This example checks both variants on the same computer.

```rust,no_run
use cageforge_config::Config;
use cageforge_permissions::PlatformId;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = Config::from_file("log.toml")?;
    for system in [PlatformId::Linux, PlatformId::Macos, PlatformId::Windows] {
        let profile = file.resolve_default_for_platform(system)?;
        let command = profile.command().ok_or("missing search program")?;
        println!("{system:?} uses {:?}", command.command().program());
    }
    Ok(())
}
```

Expect `grep` on Linux and macOS and `findstr.exe` on Windows.

For errors with a source location, use `Config::from_file_reported` or `Config::from_toml_reported`.
Read the [diagnostic report](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#configuration-boundary) with `error.report()`.

## How it works

The [resolver](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#resolution-rules) reads parent profiles from left to right.
For each profile, it applies the common rules first and the [platform settings](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#configuration-boundary) next.
A child profile can replace a rule for the same target.
The host supplies the workspace when you [run the profile](https://docs.rs/cageforge/latest/cageforge/#reuse-a-policy).
