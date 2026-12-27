# Update an application from 0.16

Use the [Rust](https://github.com/m62624/cageforge/tree/main/crates/cageforge/examples),
[Python](https://github.com/m62624/cageforge/tree/main/crates/bindings/cageforge-python/examples)
or [Java and Kotlin](https://github.com/m62624/cageforge/tree/main/crates/bindings/cageforge-java/examples)
examples for complete programs.

| In 0.16 | Change in your application |
| --- | --- |
| `session.extend(grant)` | Use `session.apply(grant)`. Review additions and restrictions before approval. Only future commands get the change. |
| `net(domain)` | Pass a second argument. For the previous behavior, use `DomainAccess::Allow` in Rust or `DomainAccess.ALLOW` in Python and the JVM. |
| A command uses the profile settings | Keep the template with `template_command()` in Rust or `command()` in Python and the JVM. Override only the settings for this command. |
| A request changes streams at launch | Set streams before approval. Use `run` with null input and two output pipes. Use `spawn` to manage pipes yourself. |

Set a positive timeout in whole milliseconds. Use `timeout(Duration)` in Rust
and the JVM or `timeout_ms(value)` in Python. For TOML, see the
[command profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/command-options.toml).

An owner can now supply [limits](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#owner-limits)
separately from the profile. Keep trusted limits outside the project's control.
Use `PolicyCeiling::sources()` to inspect the layers in Rust. The old
`policy()` and `environment()` accessors represented one layer.
Pass the requested environment to `PreflightPlan::from_policy_with_ceiling`.

Review a command again if a saved approval no longer matches. The decision
includes the command settings, policy and target identity. Do not transfer a
grant to a new request.
