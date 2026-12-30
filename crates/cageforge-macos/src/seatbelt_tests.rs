// SPDX-License-Identifier: Apache-2.0

//! Check the private profile text and glob translation before Seatbelt consumes them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::filesystem::MacosFilesystemPlan;
use crate::network::MacosNetworkPlan;
use crate::runtime::{SYSTEM_COMMAND_DIRS, is_fixed_executable};
use crate::seatbelt::{SeatbeltProfile, glob_to_seatbelt_regex, glob_to_seatbelt_regex_exact};

fn filesystem_plan(denied_path: &str) -> MacosFilesystemPlan {
    MacosFilesystemPlan {
        read_roots: vec![PathBuf::from("/workspace")],
        write_roots: vec![PathBuf::from("/workspace")],
        denied_paths: vec![PathBuf::from(denied_path)],
        write_denied_paths: vec![PathBuf::from("/workspace/readonly")],
        denied_globs: vec![
            PathBuf::from("/workspace/**/*.secret")
                .to_string_lossy()
                .into_owned(),
        ],
        unrestricted: false,
    }
}

#[test]
fn fixed_runtime_baseline_covers_system_commands() {
    let profile = SeatbeltProfile::build(
        &filesystem_plan("/workspace/private"),
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    assert!(!policy.contains("(allow process-exec)"));
    for root in SYSTEM_COMMAND_DIRS {
        assert!(
            policy.contains(&format!(
                "(allow file-read-data file-read-metadata process-exec (require-all (subpath \"{root}\")"
            )),
            "missing scoped execution grant for {root}"
        );
    }
}

#[test]
fn system_commands_exclude_exact_paths_globs_and_denied_parents() {
    let network = MacosNetworkPlan::Disabled {
        unix: Default::default(),
    };
    for root in SYSTEM_COMMAND_DIRS {
        let path = Path::new(root).join("blocked");
        let pattern = format!("{root}/blocke?");
        let plan = MacosFilesystemPlan {
            denied_paths: vec![path.clone()],
            denied_globs: vec![pattern.clone()],
            ..Default::default()
        };
        let profile = SeatbeltProfile::build(&plan, &network).unwrap();
        let policy = profile.policy();
        let rule = policy
            .lines()
            .find(|line| line.contains(&format!("(subpath \"{root}\")")))
            .expect("system command directory");
        assert!(rule.contains("process-exec"), "{rule}");
        assert!(
            rule.contains(r#"(require-not (literal (param "DENIED_PATH_0")))"#),
            "{rule}"
        );
        assert!(
            rule.contains(r#"(require-not (subpath (param "DENIED_PATH_0")))"#),
            "{rule}"
        );
        let regex = glob_to_seatbelt_regex(&pattern);
        assert!(
            rule.contains(&format!(r##"(require-not (regex #"{regex}"))"##)),
            "{rule}"
        );
        assert!(policy.contains(r#"(deny process-exec (literal (param "DENIED_PATH_0"))"#));
        assert!(policy.contains(&format!(r##"(deny process-exec (regex #"{regex}"))"##)));
    }

    let plan = MacosFilesystemPlan {
        denied_paths: vec!["/usr".into()],
        ..Default::default()
    };
    let profile = SeatbeltProfile::build(&plan, &network).unwrap();
    for root in SYSTEM_COMMAND_DIRS {
        let covered = profile.policy().contains(&format!("(subpath \"{root}\")"));
        assert_eq!(covered, !Path::new(root).starts_with("/usr"), "{root}");
    }
}

#[test]
fn fixed_runtime_classifier_does_not_cover_library_roots() {
    assert!(!is_fixed_executable(Path::new(
        "/System/Library/PrivateTool"
    )));
    assert!(!is_fixed_executable(Path::new(
        "/Library/Apple/PrivateTool"
    )));
    assert!(!is_fixed_executable(Path::new("/usr/bin-not-a-root/tool")));
}

#[test]
fn write_only_carveouts_remain_readable_in_the_profile() {
    let profile = SeatbeltProfile::build(
        &filesystem_plan("/workspace/private"),
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    assert!(policy.contains("(require-not (subpath (param \"WRITE_DENIED_PATH_0\")))"));
    assert!(!policy.contains(
        "(deny file-read* file-map-executable (subpath (param \"WRITE_DENIED_PATH_0\")))"
    ));
    assert!(
        policy
            .contains("(deny file-read* file-map-executable (subpath (param \"DENIED_PATH_0\")))")
    );
    assert!(policy.contains("(deny file-read* file-map-executable (regex #\"^/workspace/"));
    assert!(policy.contains("(deny file-write-unlink (regex #\"^/workspace/"));
    assert!(policy.contains("(deny file-write-create (regex #\"^/workspace/"));
    assert!(policy.contains(r#"[^/]*\.secret$"#));
    assert!(!policy.contains(r#"[^/]*\\.secret$"#));
    assert!(policy.contains("(deny file-write-unlink (subpath (param \"DENIED_PATH_0\")))"));
}

#[test]
fn nested_read_excludes_only_the_broader_write_grant() {
    let mut plan = filesystem_plan("/workspace/private");
    plan.read_roots.push("/workspace/shared".into());
    plan.write_roots.push("/workspace/shared/out".into());
    let profile = SeatbeltProfile::build(
        &plan,
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .unwrap();
    let policy = profile.policy();
    let exclusion = r#"(require-not (subpath (param "WRITE_DENIED_PATH_1")))"#;
    let write_rule = |root: &str| policy.lines().find(|line| line.contains(root)).unwrap();
    assert!(write_rule(r#""WRITE_ROOT_0""#).contains(exclusion));
    assert!(!write_rule(r#""WRITE_ROOT_1""#).contains(exclusion));
    assert!(!policy.contains(r#"(deny file-write* (subpath (param "WRITE_DENIED_PATH_1")))"#));
    assert!(policy.contains(r#"(deny file-write* (subpath (param "WRITE_DENIED_PATH_0")))"#));
}

#[test]
fn glob_denials_follow_write_allows_in_the_profile() {
    let profile = SeatbeltProfile::build(
        &filesystem_plan("/workspace/private"),
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    let write_allow = policy.find("(allow file-write*\n").expect("write allow");
    let glob_deny = policy
        .find("(deny file-write-create (regex #\"^/workspace/")
        .expect("glob create denial");
    assert!(glob_deny > write_allow);
}

#[test]
fn base_profile_keeps_dynamic_loader_and_standard_stdio_explicit() {
    let profile = SeatbeltProfile::build(
        &MacosFilesystemPlan::default(),
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    assert!(policy.contains("(deny file-map-executable)"));
    assert!(policy.contains("(allow file-map-executable"));
    assert!(policy.contains("(regex \"^/dev/fd/(0|1|2)$\")"));
    assert!(policy.contains("(regex \"^/dev/ttys[0-9]+$\")"));
    assert!(policy.contains("(extension \"com.apple.sandbox.pty\")"));
}

#[test]
fn base_profile_keeps_required_platform_runtime_rules_explicit() {
    let profile = SeatbeltProfile::build(
        &MacosFilesystemPlan::default(),
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    assert!(policy.contains("(iokit-registry-entry-class \"RootDomainUserClient\")"));
    assert!(policy.contains("(mac-policy-name \"vnguard\")"));
    assert!(policy.contains("(fsctl-command FSIOC_CAS_BSDFLAGS)"));
    assert!(policy.contains("/__KMP_REGISTERED_LIB_[0-9]+"));
    assert!(policy.contains("(sysctl-name \"hw.logicalcpu\")"));
    assert!(policy.contains("(sysctl-name \"kern.sysv.semmns\")"));
    assert!(policy.contains("(literal \"/dev/autofs_nowait\")"));
    assert!(policy.contains("(global-name \"com.apple.dt.automationmode.reader\")"));
    assert!(policy.contains("(global-name \"com.apple.espd\")"));
    assert!(policy.contains("(literal \"/private/etc/passwd\")"));
    assert!(policy.contains("(literal \"/System/Volumes/Data/Users\")"));
    assert!(policy.contains("com.apple.runningboard"));
    assert!(policy.contains("/private/var/run/syslog"));
}

#[test]
fn base_profile_does_not_widen_restricted_filesystem_scopes() {
    let profile = SeatbeltProfile::build(
        &MacosFilesystemPlan {
            read_roots: vec![PathBuf::from("/workspace")],
            ..MacosFilesystemPlan::default()
        },
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    assert!(!policy.contains("(allow file-read* (subpath \"/usr\"))"));
    assert!(!policy.contains("(allow file-read* (subpath \"/System\"))"));
    for root in [
        "/etc",
        "/private/etc",
        "/etc/ssl",
        "/private/etc/ssl",
        "/opt/homebrew/lib",
        "/usr/local/lib",
    ] {
        assert!(!policy.contains(&format!("(subpath \"{root}\")")));
    }
    assert!(!policy.contains("/private/etc/master.passwd"));
    for name in ["cert.pem", "openssl.cnf"] {
        assert!(policy.contains(&format!("(literal \"/private/etc/ssl/{name}\")")));
    }
    assert!(!policy.contains("file-write* (subpath \"/tmp\")"));
    assert!(!policy.contains("file-write* (subpath \"/private/tmp\")"));
    assert!(policy.contains("(subpath \"/usr/lib\")"));
    assert!(policy.contains("(subpath \"/System/Library/Frameworks\")"));
    assert!(policy.contains(
        "(allow file-read* file-map-executable process-exec\n  (require-all (subpath (param \"READ_ROOT_0\"))"
    ));
    assert!(!policy.contains(
        "(allow file-read* file-map-executable process-exec (require-all (subpath \"/\")"
    ));
    assert!(!policy.contains("user-preference-read"));
}

#[test]
fn mutating_descriptor_operations_follow_the_final_filesystem_mode() {
    for unrestricted in [false, true] {
        for tag in [None, Some(41)] {
            let profile = SeatbeltProfile::for_launch(
                &MacosFilesystemPlan {
                    unrestricted,
                    ..Default::default()
                },
                &MacosNetworkPlan::Disabled {
                    unix: Default::default(),
                },
                tag,
            )
            .unwrap();
            assert_eq!(
                profile
                    .policy()
                    .contains("(deny system-fcntl (fcntl-command 80 110)"),
                !unrestricted
            );
        }
    }
}

#[test]
fn unrestricted_profile_is_the_only_profile_that_reads_user_preferences() {
    let restricted = SeatbeltProfile::build(
        &filesystem_plan("/workspace/private"),
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("restricted profile");
    assert!(!restricted.policy().contains("user-preference-read"));

    let unrestricted = SeatbeltProfile::build(
        &MacosFilesystemPlan {
            unrestricted: true,
            ..MacosFilesystemPlan::default()
        },
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("unrestricted profile");
    assert!(unrestricted.policy().contains("user-preference-read"));
    assert!(unrestricted.policy().contains(
        r#"(allow file-read* file-map-executable process-exec (require-all (subpath "/")))"#
    ));
}

#[test]
fn writable_roots_and_protected_ancestors_cannot_be_renamed() {
    let profile = SeatbeltProfile::build(
        &MacosFilesystemPlan {
            write_roots: vec![PathBuf::from("/workspace")],
            write_denied_paths: vec![PathBuf::from("/workspace/.github/workflows")],
            ..MacosFilesystemPlan::default()
        },
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    assert!(policy.contains(
        "(deny file-write-unlink (require-all (literal (param \"WRITE_ROOT_0\")) (vnode-type DIRECTORY)))"
    ));
    assert!(policy.contains("PROTECTED_ANCESTOR_"));
    assert!(policy.contains("(vnode-type DIRECTORY) (literal (param \"PROTECTED_ANCESTOR_"));
}

#[test]
fn file_roots_use_literal_rules() {
    let temporary = tempfile::NamedTempFile::new().expect("file root");
    let profile = SeatbeltProfile::build(
        &MacosFilesystemPlan {
            read_roots: vec![temporary.path().to_path_buf()],
            ..MacosFilesystemPlan::default()
        },
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let policy = profile.policy();

    assert!(policy.contains(
        "(allow file-read* file-map-executable process-exec\n  (require-all (literal (param \"READ_ROOT_0\"))"
    ));
    assert!(!policy.contains("(subpath (param \"READ_ROOT_0\"))"));
}

#[test]
fn explicit_roots_allow_metadata_traversal_only_for_their_ancestors() {
    let root = PathBuf::from("/Users/runner/Library/Frameworks/Python.framework/Versions/3.10");
    let profile = SeatbeltProfile::build(
        &MacosFilesystemPlan {
            read_roots: vec![root.clone()],
            ..MacosFilesystemPlan::default()
        },
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");

    assert!(
        profile
            .policy()
            .contains("(allow file-read-metadata file-test-existence")
    );
    assert!(
        profile
            .definitions()
            .iter()
            .any(|definition| definition.value() == root)
    );
    assert!(
        profile.definitions().iter().any(|definition| {
            definition.value() == Path::new("/Users/runner/Library/Frameworks")
        })
    );
    assert!(
        !profile
            .definitions()
            .iter()
            .any(|definition| { definition.value() == Path::new("/Users/runner/Library/Secrets") })
    );
}

#[test]
fn definitions_are_unique_when_a_path_is_used_by_multiple_rules() {
    let profile = SeatbeltProfile::build(
        &filesystem_plan("/workspace/private"),
        &MacosNetworkPlan::Direct {
            unix: Default::default(),
        },
    )
    .expect("profile");
    let names = profile
        .definitions()
        .iter()
        .map(|definition| definition.name().to_owned())
        .collect::<Vec<_>>();
    let unique = names.iter().cloned().collect::<BTreeSet<_>>();
    assert_eq!(names.len(), unique.len());
}

#[test]
fn path_exclusions_use_component_boundaries() {
    let plan = filesystem_plan("/workspace-escape");
    let profile = SeatbeltProfile::build(
        &plan,
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect("profile");

    assert!(
        !profile
            .policy()
            .contains("(require-not (literal (param \"DENIED_PATH_0\")))")
    );
    assert!(
        profile
            .policy()
            .contains("(deny file-read* file-map-executable (subpath (param \"DENIED_PATH_0\")))")
    );
}

#[test]
fn glob_translation_is_anchored_and_keeps_path_components_bounded() {
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/**/*.secret"),
        r"^/workspace/(.*/)?[^/]*\.secret$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/private"),
        r"^/workspace/private(/.*)?$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/{private,secret}/file"),
        r"^/workspace/(private|secret)/file$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/**/{private,{secret,内部}}/[a-c][0-9].{json,toml}"),
        r"^/workspace/(.*/)?(private|(secret|内部))/[a-c][0-9]\.(json|toml)$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/[^^]/file"),
        r"^/workspace/[^\^]/file$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/literal]/file"),
        r"^/workspace/literal\]/file(/.*)?$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/[]]/file"),
        r"^/workspace/[\]]/file$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/[]-z]/file"),
        r"^/workspace/[\]-z]/file$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/a**b/file"),
        r"^/workspace/a[^/]*b/file$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/***/file"),
        r"^/workspace/[^/]*/file$"
    );
    assert_eq!(
        glob_to_seatbelt_regex("/workspace/{one,}/file"),
        r"^/workspace/one/file$"
    );
    assert_eq!(
        glob_to_seatbelt_regex_exact("/workspace/private"),
        r"^/workspace/private$"
    );
}

#[test]
fn missing_proxy_port_is_a_typed_profile_error() {
    let error = SeatbeltProfile::build(
        &MacosFilesystemPlan::default(),
        &MacosNetworkPlan::Proxy {
            unix: Default::default(),
            ingress_port: None,
        },
    )
    .expect_err("missing proxy port");
    assert!(matches!(
        error,
        crate::error::SeatbeltProfileError::InvalidFragment {
            fragment: "proxy ingress port is missing"
        }
    ));
}

#[test]
fn nul_path_and_glob_are_rejected_before_profile_rendering() {
    let mut path_plan = MacosFilesystemPlan::default();
    path_plan
        .read_roots
        .push(PathBuf::from("/workspace\0escape"));
    let path_error = SeatbeltProfile::build(
        &path_plan,
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect_err("NUL path");
    assert!(matches!(
        path_error,
        crate::error::SeatbeltProfileError::PathContainsNul { .. }
    ));

    let mut glob_plan = MacosFilesystemPlan::default();
    glob_plan
        .denied_globs
        .push("/workspace/secret\0*".to_owned());
    let glob_error = SeatbeltProfile::build(
        &glob_plan,
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .expect_err("NUL glob");
    assert!(matches!(
        glob_error,
        crate::error::SeatbeltProfileError::GlobContainsNul { .. }
    ));
}

#[test]
fn diagnostic_tags_only_annotate_existing_denials() {
    let filesystem = filesystem_plan("/workspace/private");
    let network = MacosNetworkPlan::Disabled {
        unix: Default::default(),
    };
    let plain = SeatbeltProfile::build(&filesystem, &network).unwrap();
    let traced = SeatbeltProfile::for_launch(&filesystem, &network, Some(1)).unwrap();
    let modifier = r#" (with message "cageforge-00000000000000000000000000000001")"#;
    assert!(
        traced
            .policy()
            .lines()
            .filter(|line| line.starts_with("(deny "))
            .all(|line| line.contains(modifier))
    );
    assert_eq!(traced.policy().replace(modifier, ""), plain.policy());
}

#[test]
fn shared_glob_ancestors_keep_one_exact_guard_and_both_denials() {
    let mut plan = filesystem_plan("/workspace/private");
    plan.denied_globs = vec![
        "/workspace/**/*.key".into(),
        "/workspace/**/*.pem".into(),
        "/workspace/**/*.key".into(),
    ];
    let profile = SeatbeltProfile::build(
        &plan,
        &MacosNetworkPlan::Disabled {
            unix: Default::default(),
        },
    )
    .unwrap();
    let policy = profile.policy();
    for pattern in &plan.denied_globs {
        let regex = glob_to_seatbelt_regex(pattern);
        assert_eq!(
            policy
                .matches(&format!("file-write-create (regex #\"{regex}\")"))
                .count(),
            1
        );
    }
    let exact = glob_to_seatbelt_regex_exact("/workspace/**");
    assert_eq!(
        policy
            .matches(&format!("(vnode-type DIRECTORY) (regex #\"{exact}\")"))
            .count(),
        1
    );
}

#[test]
fn indexed_exclusions_keep_nested_parameter_order() {
    let paths = (0..48)
        .rev()
        .map(|i| PathBuf::from(format!("/base/{}/child{i}", i % 4)))
        .collect::<Vec<_>>();
    let small = super::Exclusions::new(&paths, 1);
    let indexed = super::Exclusions::new(&paths, 32);
    for root in ["/base", "/base/1", "/base/11", "/base/2/child2"] {
        assert_eq!(small.under(Path::new(root)), indexed.under(Path::new(root)));
    }
}

#[test]
fn generated_profiles_keep_every_root_and_glob_as_the_plan_grows() {
    use std::io::Write;
    use std::time::Instant;

    let network = MacosNetworkPlan::Disabled {
        unix: Default::default(),
    };
    for (roots, rules) in [(1, 1), (1, 64), (16, 4), (16, 64)] {
        let paths: Vec<_> = (0..roots)
            .map(|i| PathBuf::from(format!("/workspace/root-{i}")))
            .collect();
        let plan = MacosFilesystemPlan {
            denied_paths: paths.iter().map(|p| p.join("private")).collect(),
            denied_globs: (0..rules)
                .map(|i| format!("/workspace/**/*.secret{i}"))
                .collect(),
            write_roots: paths.clone(),
            read_roots: paths,
            ..Default::default()
        };
        let mut samples = Vec::new();
        let expected = SeatbeltProfile::build(&plan, &network).unwrap();
        for _ in 0..20 {
            let start = Instant::now();
            let profile = SeatbeltProfile::build(&plan, &network).unwrap();
            samples.push(start.elapsed().as_micros());
            assert_eq!(profile.policy(), expected.policy());
        }
        for path in &plan.denied_paths {
            assert!(
                expected
                    .definitions()
                    .iter()
                    .any(|definition| definition.value() == path)
            );
        }
        for glob in &plan.denied_globs {
            let regex = glob_to_seatbelt_regex(glob);
            assert_eq!(
                expected
                    .policy()
                    .matches(&format!("file-write-create (regex #\"{regex}\")"))
                    .count(),
                1
            );
        }
        samples.sort_unstable();
        writeln!(std::io::stderr().lock(),
            "Seatbelt build roots={roots} globs={rules} median_us={} p95_us={} profile_bytes={} definitions={}",
            (samples[9]+samples[10])/2,samples[18],expected.policy().len(),expected.definitions().len()).unwrap();
    }
}
