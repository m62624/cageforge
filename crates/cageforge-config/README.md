> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-config

Read trusted TOML files for [Cageforge](https://github.com/m62624/cageforge).
Resolve a profile to inspect its permissions, command and gateway settings.
See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network access and IPC.
To run the selected command, use the [Rust facade](https://docs.rs/cageforge/latest/cageforge/#load-a-log-profile)
or follow the [CLI log example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
[`CONFIG_TEMPLATES`](https://docs.rs/cageforge-config/latest/cageforge_config/constant.CONFIG_TEMPLATES.html)
lists the [offline examples](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples)
in the same order as the CLI, Python and Java/Kotlin. Each entry pairs a
default profile name with a complete TOML string. The first comment describes
the example in `cageforge-cli manual examples --help`.
Use `Config::from_toml` to read the document or save it beside
the files it names. Keep the default `parser` feature to resolve profiles.
Disable default features to embed just the catalog.

The [network-cidr example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/templates/network-cidr.toml)
allows port 443 in `192.168.0.0/24` except at `192.168.0.42`. Use the same
[CIDR rules](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
in a profile or a ceiling. See the prefix notation for
[IPv4](https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1) and
[IPv6](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.3).

## Find the default profile

Set `default_profile` at the top of the file. An explicit name takes priority.
Cageforge never selects the first profile by position. Each profile can have
a one-line description of up to 160 Unicode characters. This profile leaves
the choice of program to the caller.

```rust
use cageforge_config::{Config, ConfigError, NetworkMode};

fn main() -> Result<(), ConfigError> {
    let config = Config::from_toml(r#"
        default_profile = "report"
        [profiles.report]
        description = "Read the build report"
        [profiles.report.filesystem]
        paths = [{ path = "report.txt", access = "read" }]
        [profiles.report.network]
        mode = "disabled"
    "#)?;
    assert_eq!(config.default_profile_name(), Some("report"));
    let report = config.resolve_default()?;
    assert_eq!(report.description(), Some("Read the build report"));
    assert_eq!(report.policy().network().mode(), NetworkMode::Disabled);
    assert!(report.command().is_none());
    Ok(())
}
```

## Check the program for each system

Save [log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml) in your working directory.
This example checks all three systems on the same computer.

```rust,no_run
use cageforge_config::{Config, PlatformId};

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

## Load an owner limit

Select the named ceiling from trusted TOML. The returned object keeps its
own path base even when the caller attaches it to a different profile.
Use `PolicyCeiling::from_file(path, name)` for a trusted file.
Here the [offline ceiling](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#offline-profiles-and-network-access) keeps the tool offline even with [on-demand approval](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes).

```rust
use cageforge_config::{LoadPolicyCeiling, PolicyCeiling};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::current_dir()?;
    let source = r#"
        [ceilings.review.filesystem]
        system = "standard"
        paths = [{ path = "app", access = "read" }]
        [ceilings.review.network]
        mode = "disabled"
    "#;
    let owner = PolicyCeiling::from_toml(source, "review", &base)?;
    let layer = owner.layers().next().ok_or("missing owner limit")?;
    assert_eq!(layer.source().name(), Some("review"));
    assert_eq!(layer.source().base_directory(), Some(base.as_path()));
    Ok(())
}
```

To limit traffic across commands, set [session network limits](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#session-network-limits).
Read the requested values with `profile.policy().network().network_limits()`
and the owner's maximum with `owner.network_limits()`.

## Resolve inherited rules

The [resolver](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#resolution-rules) reads parent profiles from left to right.
For each profile, it applies the common rules first and the [platform settings](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#profiles-and-platform-settings) next.
A child profile can replace an allow rule. An inherited filesystem deny stays in effect.

## Resolve relative paths

Relative paths start in the directory that contains the TOML file.
If a TOML string uses relative paths, supply an absolute base directory.
A trusted host may override that base. Selecting a directory grants no access.
See the [owner limits guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#owner-limits).
