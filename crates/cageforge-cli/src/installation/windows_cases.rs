// SPDX-License-Identifier: Apache-2.0

//! The filesystem and records are real temporary files. Only the Windows
//! Installer inventory, PATH and the release hash list come from fixtures.
//! No historical CLI needs to run in the test process.

use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::super::{EXE, FILES, Locations, TARGET, checksum, command, display};
use super::{Inventory, WindowsSources};

struct Machine {
    temp: TempDir,
    loc: Locations,
    msi: Vec<(PathBuf, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Package {
    Msi,
    PowerShell,
    Cargo,
    Binstall,
    Zip,
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Single,
    Shadowed,
    Duplicate,
    Conflict,
}

const OLD: &str = "0.14.1";
const NEW: &str = "0.19.0";

fn contents(name: &str, version: &str) -> String {
    format!("{name} {version}")
}

fn hashes(version: &str) -> Vec<String> {
    FILES
        .iter()
        .map(|name| checksum(contents(name, version).as_bytes()))
        .collect()
}

impl Machine {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("Test user [Путь]");
        let loc = Locations {
            default_bin: home.join("Programs").join("Cageforge").join("bin"),
            config: home.join("config"),
            fallback_config: None,
            running: home.join("staging").join(EXE),
            cargo: vec![home.join(".cargo")],
            path: vec![],
        };
        fs::create_dir_all(&loc.config).unwrap();
        // cargo install --list can create these even without installed packages.
        fs::create_dir_all(&loc.cargo[0]).unwrap();
        fs::write(loc.cargo[0].join(".crates2.json"), b"").unwrap();
        fs::write(loc.cargo[0].join(".crates.toml"), b"").unwrap();
        Self {
            temp,
            loc,
            msi: vec![],
        }
    }

    fn bin(&self, package: Package, version: &str) -> PathBuf {
        match package {
            Package::Msi => self
                .temp
                .path()
                .join("Program Files")
                .join("cageforge-cli")
                .join("bin"),
            Package::Zip => self.temp.path().join(format!("portable-{version}")),
            _ => self.loc.cargo[0].join("bin"),
        }
    }

    fn place(&mut self, package: Package, version: &str) -> PathBuf {
        self.place_at(package, version, self.bin(package, version))
    }

    fn place_at(&mut self, package: Package, version: &str, bin: PathBuf) -> PathBuf {
        fs::create_dir_all(&bin).unwrap();
        let exe = bin.join(EXE);
        let names = if matches!(package, Package::Cargo | Package::Binstall) {
            &FILES[..1]
        } else {
            FILES
        };
        for name in names {
            fs::write(bin.join(name), contents(name, version)).unwrap();
        }
        match package {
            Package::Msi => self.msi = vec![(exe.clone(), version.to_owned())],
            Package::PowerShell => self.receipt(&bin, version),
            Package::Cargo | Package::Binstall => self.cargo(version, package == Package::Binstall),
            Package::Zip => {}
        }
        if !self.loc.path.contains(&bin) {
            let index = match package {
                Package::Msi => 0,
                Package::Zip => self.loc.path.len(),
                _ => self.msi.len(),
            };
            self.loc.path.insert(index, bin);
        }
        exe
    }

    fn cargo(&self, version: &str, binstall: bool) {
        let root = &self.loc.cargo[0];
        let source = "registry+https://github.com/rust-lang/crates.io-index";
        let key = format!("cageforge-cli {version} ({source})");
        let index = json!({"installs": {key: {"bins": [EXE]}}});
        fs::write(root.join(".crates2.json"), index.to_string()).unwrap();
        let extra = root.join("binstall").join("crates-v1.json");
        if binstall {
            fs::create_dir_all(extra.parent().unwrap()).unwrap();
            let row = json!({
                "name": "cageforge-cli", "bins": ["cageforge-cli"],
                "current_version": version, "source": {"url": source},
            });
            fs::write(extra, row.to_string()).unwrap();
        } else if extra.exists() {
            // A single Cargo record without an independent binstall claim.
            fs::remove_file(extra).unwrap();
        }
    }

    fn receipt(&self, bin: &Path, version: &str) {
        let digests = FILES
            .iter()
            .copied()
            .zip(hashes(version))
            .collect::<std::collections::BTreeMap<_, _>>();
        let payload = json!({
            "version": version, "binaries": FILES,
            "install_prefix": bin.parent().unwrap(), "install_layout": "cargo-home",
            "source": {"release_type":"github","owner":"m62624","name":"cageforge","app_name":"cageforge-cli"},
            "provider": {"source":"cargo-dist","version":"0.34.0"},
            "cageforge": {"target": TARGET, "sha256": digests},
        });
        fs::write(self.loc.receipt(), payload.to_string()).unwrap();
    }

    fn scan(&self) -> Inventory {
        self.scan_with(WindowsSources {
            fresh_path: std::env::join_paths(&self.loc.path).map_err(std::io::Error::other),
            program_files: Some(self.temp.path().join("Program Files")),
            registrations: Ok(self.msi.clone()),
        })
    }

    fn scan_with(&self, sources: WindowsSources) -> Inventory {
        let digests = [hashes(OLD), hashes(NEW)];
        let releases = [OLD, NEW]
            .into_iter()
            .zip(&digests)
            .map(|(v, h)| {
                (
                    v.parse::<Version>().unwrap(),
                    h.iter().map(String::as_str).collect(),
                )
            })
            .collect::<Vec<_>>();
        Inventory::scan_files(
            &self.loc,
            Some(&self.loc.default_bin.join(EXE)),
            &releases,
            sources,
        )
    }
}

#[test]
fn all_installer_pairs_distinguish_files_from_records() {
    use Outcome::{Conflict, Duplicate, Shadowed, Single};
    use Package::{Binstall, Cargo, Msi, PowerShell, Zip};

    // Rows and columns are installation order. Entries are the expected
    // diagnoses for old then new, followed by new then old. MSI came first
    // in PATH, followed by the shared Cargo bin and then portable folders.
    let packages = [Msi, PowerShell, Cargo, Binstall, Zip];
    let matrix = [
        [
            (Single, Single),
            (Shadowed, Duplicate),
            (Shadowed, Duplicate),
            (Shadowed, Duplicate),
            (Shadowed, Duplicate),
        ],
        [
            (Duplicate, Shadowed),
            (Single, Single),
            (Single, Single),
            (Conflict, Conflict),
            (Shadowed, Duplicate),
        ],
        [
            (Duplicate, Shadowed),
            (Conflict, Conflict),
            (Single, Single),
            (Single, Single),
            (Shadowed, Duplicate),
        ],
        [
            (Duplicate, Shadowed),
            (Conflict, Conflict),
            (Single, Single),
            (Single, Single),
            (Shadowed, Duplicate),
        ],
        [
            (Duplicate, Shadowed),
            (Duplicate, Shadowed),
            (Duplicate, Shadowed),
            (Duplicate, Shadowed),
            (Shadowed, Duplicate),
        ],
    ];
    for (first, row) in packages.into_iter().zip(matrix) {
        for (second, (up, down)) in packages.into_iter().zip(row) {
            for (a, b, expected) in [(OLD, NEW, up), (NEW, OLD, down)] {
                let case = format!("{first:?} {a}, {second:?} {b}");
                let mut host = Machine::new();
                let path_a = host.place(first, a);
                // An older MSI and Cargo over a foreign EXE both refused to write.
                let refused = (first == Msi && second == Msi && b == OLD)
                    || (first == PowerShell && second == Cargo);
                let path_b = if refused {
                    host.bin(second, b).join(EXE)
                } else {
                    host.place(second, b)
                };
                let (active, count, code) = match expected {
                    Single => (if refused { a } else { b }, 1, None),
                    Conflict => (b, 1, Some("cli_ownership_conflict")),
                    Shadowed => (OLD, 2, Some("cli_shadowed")),
                    Duplicate => (NEW, 2, Some("cli_duplicate")),
                };
                let selected = if active == a { &path_a } else { &path_b };
                let inventory = host.scan();
                assert_eq!(inventory.copies.len(), count, "{case}: {inventory:?}");
                assert_eq!(inventory.first.as_ref(), Some(selected), "{case}");
                assert_eq!(inventory.fresh.as_ref(), Some(&inventory.first), "{case}");
                assert_eq!(
                    inventory
                        .find(selected)
                        .unwrap()
                        .version
                        .as_ref()
                        .unwrap()
                        .to_string(),
                    active,
                    "{case}"
                );
                let warnings = inventory.warnings(selected);
                assert_eq!(
                    warnings.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
                    code.as_slice(),
                    "{case}: {warnings:?}"
                );
                if let Some((_, message)) = warnings.first() {
                    assert!(
                        message.contains(&display(&path_a)) && message.contains(&display(&path_b)),
                        "{case}: {message}"
                    );
                    if matches!(expected, Conflict) {
                        assert!(
                            message.contains("Cargo") && message.contains("PowerShell"),
                            "{case}: {message}"
                        );
                        assert!(
                            !message.contains("cargo uninstall")
                                && !message.contains("delete only"),
                            "{case}: {message}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn metadata_gaps_do_not_suggest_an_unverified_upgrade() {
    let mut host = Machine::new();
    let cargo = host.place(Package::Cargo, OLD);
    let portable = host.place(Package::Zip, NEW);
    fs::write(&cargo, b"unknown build").unwrap();
    let inventory = host.scan();
    let first = inventory.find(&cargo).unwrap();
    assert!(first.version.is_none());
    let warnings = inventory.warnings(&portable);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].0, "cli_duplicate");
    assert!(warnings[0].1.contains("Unknown"));
    assert!(!warnings[0].1.contains("selects an older"));

    fs::remove_file(&cargo).unwrap();
    let inventory = host.scan();
    assert_eq!(inventory.first.as_ref(), Some(&portable));
    let warnings = inventory.warnings(&portable);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].0, "cli_stale_path");
    assert!(warnings[0].1.contains(&display(&cargo)));
}

#[test]
fn same_version_distinct_files_and_aliases_have_different_advice() {
    let mut host = Machine::new();
    let msi = host.place(Package::Msi, NEW);
    let zip = host.place(Package::Zip, NEW);
    let inventory = host.scan();
    let warnings = inventory.warnings(&msi);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].0, "cli_duplicate");
    assert!(warnings[0].1.contains("Installed apps"));

    fs::remove_file(&zip).unwrap();
    fs::hard_link(&msi, &zip).unwrap();
    let inventory = host.scan();
    assert_eq!(inventory.copies.len(), 1);
    let warnings = inventory.warnings(&msi);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].1.contains("same file"));
    assert!(!warnings[0].1.contains("Installed apps"));

    fs::remove_file(&zip).unwrap();
    host.loc.path.push(msi.parent().unwrap().to_owned());
    assert!(host.scan().warnings(&msi).is_empty());
}

#[test]
fn an_empty_script_path_is_not_a_second_copy_or_a_reason_to_remove_cargo() {
    let mut host = Machine::new();
    let exe = host.place(Package::Cargo, NEW);
    host.loc.running = exe.clone();
    host.loc.path.push(host.loc.default_bin.clone());
    let inventory = Inventory::scan_files(
        &host.loc,
        None,
        &[],
        WindowsSources {
            fresh_path: Ok(std::env::join_paths(&host.loc.path).unwrap()),
            registrations: Ok(vec![]),
            program_files: None,
        },
    );
    let warnings = inventory.warnings(&exe);
    assert!(
        warnings.iter().any(|(code, text)| *code == "cli_stale_path"
            && text.contains(&display(&host.loc.default_bin)))
    );
    assert_eq!(inventory.copies.len(), 1);
    assert!(
        warnings
            .iter()
            .all(|(_, text)| !text.contains("cargo uninstall"))
    );
}

#[test]
fn registry_failures_and_changes_to_path_are_separate_observations() {
    let mut host = Machine::new();
    let path = host.place(Package::PowerShell, NEW);
    let old_window = std::mem::take(&mut host.loc.path);
    let inventory = host.scan_with(WindowsSources {
        fresh_path: Ok(std::env::join_paths(old_window).unwrap()),
        registrations: Ok(vec![]),
        program_files: None,
    });
    let warnings = inventory.warnings(&path);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].0, "cli_stale_path");
    let status = inventory.path_status().replace(&display(&path), "<script>");
    insta::assert_snapshot!(status, @r"
    First in current PATH: No executable found
    First in a new terminal: 0.19.0  PowerShell  <script>
    ");

    let inventory = host.scan_with(WindowsSources {
        fresh_path: Err(std::io::ErrorKind::PermissionDenied.into()),
        registrations: Err(std::io::ErrorKind::PermissionDenied.into()),
        program_files: None,
    });
    assert_eq!(inventory.fresh, None);
    assert!(
        inventory
            .path_status()
            .contains("First in a new terminal: Unknown")
    );
    let warnings = inventory.warnings(&path);
    assert_eq!(warnings.len(), 2);
    assert!(
        warnings
            .iter()
            .all(|(code, _)| *code == "cli_scan_incomplete")
    );
}

#[test]
fn a_current_msi_with_older_unversioned_helpers_is_a_mixed_installation() {
    let mut host = Machine::new();
    let exe = host.place(Package::Msi, NEW);
    fs::write(&exe, b"rebuilt CLI with an MSI registration").unwrap();
    for name in &FILES[1..] {
        fs::write(exe.with_file_name(name), contents(name, OLD)).unwrap();
    }
    let inventory = host.scan();
    let warnings = inventory.warnings(&exe);
    assert!(
        warnings
            .iter()
            .any(|(code, text)| *code == "cli_ownership_conflict"
                && text.contains(OLD)
                && text.contains(FILES[1])
                && text.contains(FILES[2]))
    );
}

#[test]
fn a_missing_cli_does_not_free_a_registered_cargo_destination() {
    let mut host = Machine::new();
    let exe = host.place(Package::Cargo, OLD);
    host.loc.default_bin = exe.parent().unwrap().to_owned();
    fs::remove_file(exe).unwrap();
    assert!(host.scan().reserved);
}

#[test]
fn missing_helper_or_wrong_receipt_target_never_authorizes_removal() {
    let mut host = Machine::new();
    let path = host.place(Package::PowerShell, NEW);
    let helper = path.with_file_name(FILES[1]);
    fs::remove_file(&helper).unwrap();
    let warnings = host.scan().warnings(&path);
    assert_eq!(warnings[0].0, "cli_ownership_conflict");
    assert!(warnings[0].1.contains(&display(&helper)));
    assert!(!warnings[0].1.contains("delete only"));

    let receipt = host.loc.receipt();
    let mut doc: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    doc["cageforge"]["target"] = json!("different-triple");
    fs::write(&receipt, doc.to_string()).unwrap();
    let inventory = host.scan();
    let warnings = inventory.warnings(&path);
    assert!(warnings.iter().any(|(code, message)| {
        *code == "cli_scan_incomplete" && message.contains(&display(&receipt))
    }));
    assert!(
        !inventory
            .find(&path)
            .unwrap()
            .advice(false)
            .contains("delete only")
    );
}

#[test]
fn setup_removal_names_the_verified_msi_and_only_an_existing_cache() {
    let mut host = Machine::new();
    let exe = host.place(Package::Msi, NEW);
    let inventory = host.scan();
    let hint = inventory.removal_hint(&exe, false, true);
    // The real temp directory can itself contain apostrophes. Normalize
    // the PowerShell-quoted spelling separately from the display path.
    let snapshot = hint
        .replace(&command(&exe), "'<msi>'")
        .replace(&display(&exe), "<msi>");
    insta::assert_snapshot!(snapshot, @r"
    The CLI is still installed at <msi>.
    To clear this version's helper cache first, run
      & '<msi>' helpers remove --yes
    To remove this copy, uninstall cageforge-cli 0.19.0 in Settings > Apps > Installed apps.
    ");
    let no_cache = inventory.removal_hint(&exe, false, false);
    assert!(no_cache.contains(&display(&exe)));
    assert!(no_cache.contains("Installed apps"));
    assert!(!no_cache.contains("helpers remove"));
}

#[test]
fn setup_removal_lists_only_the_three_verified_powershell_files_at_either_location() {
    for shared in [false, true] {
        let mut host = Machine::new();
        let bin = if shared {
            host.loc.cargo[0].join("bin")
        } else {
            host.loc.default_bin.clone()
        };
        let exe = host.place_at(Package::PowerShell, NEW, bin.clone());
        let unrelated = bin.join("other.exe");
        fs::write(&unrelated, b"keep").unwrap();
        let hint = host.scan().removal_hint(&exe, false, false);
        assert!(hint.contains("PowerShell"), "{hint}");
        let named: Vec<_> = hint.lines().filter_map(|s| s.strip_prefix("  ")).collect();
        let files: Vec<_> = FILES.iter().map(|name| display(&bin.join(name))).collect();
        assert_eq!(named, files, "{hint}");
        assert!(hint.contains(&display(&host.loc.receipt())));
        assert!(!hint.contains("cargo uninstall"));
        assert!(!hint.contains("helpers remove"));
        assert_eq!(fs::read(unrelated).unwrap(), b"keep");
        for name in FILES {
            assert_eq!(
                fs::read_to_string(bin.join(name)).unwrap(),
                contents(name, NEW)
            );
        }
    }
}

#[test]
fn pending_recovery_takes_priority_even_when_another_copy_is_first() {
    let mut host = Machine::new();
    let first = host.place(Package::Msi, OLD);
    let running = host.place(Package::PowerShell, NEW);
    let inventory = host.scan();
    assert_eq!(inventory.first.as_ref(), Some(&first));
    let pending = inventory.removal_hint(&running, true, true);
    let snapshot = pending
        .replace(&command(&running), "'<running>'")
        .replace(&display(&running), "<running>");
    insta::assert_snapshot!(snapshot, @r"
    The CLI is still installed at <running>.
    Keep this copy and its helpers for recovery.
      & '<running>' setup prune --recovery
    ");
    let done = inventory.removal_hint(&running, false, true);
    assert!(done.contains(&format!("& {} doctor", command(&running))));
    assert!(!done.contains(&display(&first)));
    assert!(!done.contains("helpers remove"));
    assert!(!done.contains("delete only"));
}

#[test]
fn incomplete_or_damaged_installations_require_inspection_before_removal() {
    let mut host = Machine::new();
    let exe = host.place(Package::PowerShell, NEW);
    let incomplete = host.scan_with(WindowsSources {
        fresh_path: Ok(std::env::join_paths(&host.loc.path).unwrap()),
        registrations: Err(std::io::ErrorKind::PermissionDenied.into()),
        program_files: None,
    });
    assert!(!incomplete.incomplete.is_empty());
    let setup = exe.with_file_name(FILES[1]);
    fs::write(&setup, b"replaced independently").unwrap();
    let damaged = host.scan();
    assert!(!damaged.find(&exe).unwrap().conflicts.is_empty());
    for inventory in [incomplete, damaged] {
        let hint = inventory.removal_hint(&exe, false, true);
        assert!(
            hint.contains(&format!("& {} doctor", command(&exe))),
            "{hint}"
        );
        for unsafe_advice in [
            "helpers remove",
            "delete only",
            "cargo uninstall",
            "Installed apps",
        ] {
            assert!(!hint.contains(unsafe_advice), "{hint}");
        }
    }
}

#[test]
fn setup_removal_requires_a_matching_cargo_record_for_the_exact_root() {
    let mut host = Machine::new();
    let root = host.temp.path().join("user's Cargo");
    host.loc.cargo[0] = root.clone();
    let exe = host.place(Package::Binstall, NEW);
    let hint = host.scan().removal_hint(&exe, false, false);
    assert!(
        hint.contains(&format!(
            "cargo uninstall --root {} cageforge-cli",
            command(&root)
        )),
        "{hint}"
    );
    assert!(hint.contains("user''s Cargo"));
    assert!(!hint.contains("delete only"));
    let index = root.join(".crates2.json");
    fs::remove_file(&index).unwrap();
    let untracked = host.scan().removal_hint(&exe, false, false);
    assert!(!untracked.contains("cargo uninstall"), "{untracked}");
    assert!(untracked.contains("binstall"), "{untracked}");
    fs::write(index, b"{").unwrap();
    let malformed = host.scan().removal_hint(&exe, false, true);
    assert!(
        malformed.contains(&format!("& {} doctor", command(&exe))),
        "{malformed}"
    );
    assert!(!malformed.contains("cargo uninstall"));
    assert!(!malformed.contains("helpers remove"));
}

#[test]
fn a_failed_update_never_reuses_the_old_removal_advice_after_an_external_edit() {
    use super::super::commit::Batch;

    let mut host = Machine::new();
    let exe = host.place(Package::PowerShell, OLD);
    let bin = exe.parent().unwrap();
    let receipt = host.loc.receipt();
    let previous = fs::read(&receipt).unwrap();
    let advice = host.scan().removal_hint(&exe, false, false);
    assert!(advice.contains("delete only"));
    let mut tx = Batch::begin(bin).unwrap();
    for (name, hash) in FILES.iter().zip(hashes(OLD)) {
        tx.stage(
            &bin.join(name),
            Some(&hash),
            contents(name, NEW).as_bytes(),
            true,
        )
        .unwrap();
    }
    tx.stage(&receipt, Some(&checksum(&previous)), b"new receipt", false)
        .unwrap();
    let helper = bin.join(FILES[1]);
    let error = tx
        .commit(|| {
            fs::write(&helper, b"external change").unwrap();
            Err(std::io::Error::other("PATH conflict"))
        })
        .unwrap_err();
    assert!(error.to_string().contains(&display(&helper)), "{error}");
    assert_eq!(fs::read(&receipt).unwrap(), previous);
    assert_eq!(fs::read_to_string(&exe).unwrap(), contents(EXE, OLD));
    assert_eq!(fs::read(&helper).unwrap(), b"external change");
    let hint = host.scan().removal_hint(&exe, false, true);
    assert!(
        hint.contains(&format!("& {} doctor", command(&exe))),
        "{hint}"
    );
    assert!(!hint.contains("delete only"));
    assert!(!hint.contains("helpers remove"));
}
