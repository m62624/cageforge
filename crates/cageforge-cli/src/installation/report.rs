// SPDX-License-Identifier: Apache-2.0

//! Show observations and the next safe action. Only the installer has a
//! before-and-after view. Doctor never infers a previous invocation.

use std::path::Path;

use super::inventory::{Installation, Inventory, Owner};
use super::{command, display, platform, same, version};

impl Installation {
    pub fn label(&self) -> String {
        let version = self
            .version
            .as_ref()
            .map_or_else(|| "Unknown".to_string(), ToString::to_string);
        let owner = if self.conflicts.is_empty() {
            self.owner.name()
        } else {
            "Unconfirmed"
        };
        format!("{version}  {owner}  {}", display(&self.path))
    }

    pub fn advice(&self, update: bool) -> String {
        if !self.conflicts.is_empty() || !self.aliases.is_empty() {
            return format!(
                "Leave {} in place until you verify who installed it.",
                display(&self.path)
            );
        }
        match &self.owner {
            Owner::Script(_) if update => format!(
                "Use the {} installer to update this copy in place.",
                self.owner.name()
            ),
            Owner::Script(receipt) => {
                let mut text = format!(
                    "To remove this {} installation, delete only these files:",
                    self.owner.name()
                );
                for name in super::FILES {
                    let p = receipt.bin.join(name);
                    if super::regular(&p) {
                        text.push_str(&format!("\n  {}", display(&p)));
                    }
                }
                text.push_str(&format!("\nOptional receipt: {}", display(&receipt.path)));
                if receipt.added_path {
                    text.push_str(&format!(
                        "\nThe installer added {} to PATH. Keep it if other programs use it.",
                        display(&receipt.bin)
                    ));
                } else {
                    text.push_str("\nKeep shared folders on PATH.");
                }
                text
            }
            Owner::Cargo(c) => {
                let root = self.path.parent().unwrap().parent().unwrap();
                let quote = command(root);
                let record = format!("Cargo lists {} in {}.", c.version, display(&c.records[0]));
                if !c.tracked {
                    return format!(
                        "{record} Check the binstall destination. Cargo has no matching uninstall entry."
                    );
                }
                if update && c.pinned {
                    return format!(
                        "{record} Check the requested version with cargo install --list --root {quote} before changing it."
                    );
                }
                if update && !c.registry {
                    return format!(
                        "{record} Check the original source with cargo install --list --root {quote}."
                    );
                }
                let action = if update && c.binstall {
                    format!("cargo binstall --root {quote} cageforge-cli")
                } else if update {
                    format!("cargo install --locked --root {quote} cageforge-cli")
                } else {
                    format!("cargo uninstall --root {quote} cageforge-cli")
                };
                let verb = if update { "update" } else { "remove" };
                format!("{record} To {verb} this copy, run {action}.")
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Owner::Brew => {
                let prefix = platform::brew_prefix(&self.path)
                    .map(|p| display(&p))
                    .unwrap_or_else(|| "the original prefix".to_owned());
                let action = if update { "upgrade" } else { "uninstall" };
                format!(
                    "Check brew --prefix. Only if it matches {prefix}, run brew {action} cageforge-cli."
                )
            }
            #[cfg(target_os = "windows")]
            Owner::Msi if update => {
                "Use the matching Windows MSI installer to update this copy.".to_owned()
            }
            #[cfg(target_os = "windows")]
            Owner::Msi => format!(
                "To remove this copy, uninstall cageforge-cli {} in Settings > Apps > Installed apps.",
                self.version
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default()
            ),
            Owner::Unknown => format!(
                "Could not verify who installed {}. Check its source or choose an empty folder.",
                display(&self.path)
            ),
        }
    }
}

impl Inventory {
    #[cfg(target_os = "windows")]
    pub fn removal_hint(&self, exe: &Path, pending: bool, cache: bool) -> String {
        let mut message = format!("The CLI is still installed at {}.", display(exe));
        let call = format!("{}{}", platform::PREFIX, command(exe));
        if pending {
            message.push_str(&format!(
                "\nKeep this copy and its helpers for recovery.\n  {call} setup prune --recovery"
            ));
            return message;
        }
        let copy = self.find(exe);
        let conflict = self.copies.len() != 1
            || !self.incomplete.is_empty()
            || !self.stale.is_empty()
            || copy.is_none_or(|c| !c.aliases.is_empty() || !c.conflicts.is_empty());
        if conflict {
            message.push_str(&format!(
                "\nCheck which copy to keep before removing anything.\n  {call} doctor"
            ));
        } else {
            if cache {
                message.push_str(&format!("\nTo clear this version's helper cache first, run\n  {call} helpers remove --yes"));
            }
            if let Some(copy) = copy {
                message.push('\n');
                message.push_str(&copy.advice(false));
            }
        }
        message
    }

    pub fn summary(&self, running: &Path) -> String {
        let name = self
            .find(running)
            .filter(|c| c.conflicts.is_empty())
            .map_or("Unknown", |c| c.owner.name());
        format!("Running CLI: {}  {name}  {}", version(), display(running))
    }

    pub fn warnings(&self, running: &Path) -> Vec<(&'static str, String)> {
        let mut warnings = Vec::new();
        for message in &self.incomplete {
            warnings.push((
                "cli_scan_incomplete",
                format!("{message} Check the result with {}.", platform::CHECK),
            ));
        }
        for message in &self.stale {
            warnings.push(("cli_stale_path", message.clone()))
        }
        for copy in &self.copies {
            if !copy.conflicts.is_empty() {
                warnings.push((
                    "cli_ownership_conflict",
                    format!(
                        "{}\n{}\n{}",
                        copy.label(),
                        copy.conflicts.join("\n"),
                        copy.advice(false)
                    ),
                ));
            }
            if !copy.aliases.is_empty() {
                let paths = copy
                    .aliases
                    .iter()
                    .map(|p| display(p))
                    .collect::<Vec<_>>()
                    .join("\n  ");
                warnings.push(("cli_duplicate",format!("These paths refer to the same file. Check the links before removing anything.\n  {}\n  {paths}",display(&copy.path))));
            }
        }
        if self.copies.len() > 1 {
            let first = self.first.as_deref().and_then(|p| self.find(p));
            let shadowed = first.is_some_and(|c| {
                c.version.as_ref().is_some_and(|current| {
                    self.copies
                        .iter()
                        .any(|other| other.version.as_ref().is_some_and(|v| v > current))
                })
            });
            let mut message = if shadowed {
                "PATH selects an older Cageforge CLI.".to_owned()
            } else if self.copies.len() == 2
                && let Some(v) = &self.copies[0].version
                && self.copies[1].version.as_ref() == Some(v)
            {
                format!("Multiple Cageforge CLI installations found. Both copies are {v}.")
            } else {
                "Multiple Cageforge CLI installations found.".to_owned()
            };
            message.push_str(&format!(
                "\n{}\n{}",
                self.summary(running),
                self.path_status()
            ));
            message.push_str("\nIf you want to remove a copy, check its path first.");
            for c in &self.copies {
                message.push_str(&format!("\n  {}", c.label()));
                if !self.invalid_records && c.conflicts.is_empty() && c.aliases.is_empty() {
                    message.push_str(&format!("\n  {}", c.advice(false)));
                }
            }
            message.push_str(&format!(
                "\nTo check this copy directly, run {}{} --version",
                platform::PREFIX,
                command(running)
            ));
            message.push_str(&format!(
                "\nCheck the result in a new terminal with {}.",
                platform::CHECK
            ));
            warnings.push((
                if shadowed {
                    "cli_shadowed"
                } else {
                    "cli_duplicate"
                },
                message,
            ));
        }
        #[cfg(target_os = "windows")]
        if let Some(fresh) = &self.fresh
            && fresh != &self.first
            && !fresh
                .as_ref()
                .zip(self.first.as_ref())
                .is_some_and(|(a, b)| same(a, b))
            && self.copies.len() <= 1
        {
            warnings.push((
                "cli_stale_path",
                format!(
                    "{}\nOpen a new terminal and check {}.",
                    self.path_status(),
                    platform::CHECK
                ),
            ));
        }
        warnings
    }

    pub fn path_status(&self) -> String {
        let label = |path: Option<&Path>| match path {
            Some(p) => self.find(p).map_or_else(|| display(p), |c| c.label()),
            None => "No executable found".to_string(),
        };
        let current = format!("First in current PATH: {}", label(self.first.as_deref()));
        #[cfg(target_os = "windows")]
        let current = format!(
            "{current}\nFirst in a new terminal: {}",
            self.fresh
                .as_ref()
                .map_or_else(|| "Unknown".to_owned(), |p| label(p.as_deref()))
        );
        current
    }

    pub fn after_install(&self, exe: &Path) {
        println!("{}", self.path_status());
        if self.first.as_ref().is_none_or(|p| !same(p, exe)) {
            if let Some(p) = &self.first {
                eprintln!("Warning: the command name still selects {}.", display(p));
            }
            println!(
                "To use this copy now, run {}{} --version",
                platform::PREFIX,
                command(exe)
            );
            #[cfg(target_os = "windows")]
            if self
                .fresh
                .as_ref()
                .is_some_and(|p| p.as_ref().is_some_and(|p| same(p, exe)))
            {
                println!(
                    "Close and reopen the terminal, then check {}.",
                    platform::CHECK
                );
            } else {
                println!(
                    "Check {} in a new terminal. A system installation can take priority over your user PATH.",
                    platform::CHECK
                );
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Some(dir) = exe.parent() {
                println!(
                    "Check {} in a new terminal. If needed, put {} first in PATH.",
                    platform::CHECK,
                    display(dir)
                );
            }
        } else {
            println!("Run cageforge-cli --version to check the installation.");
        }
    }
}
