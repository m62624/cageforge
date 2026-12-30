// SPDX-License-Identifier: Apache-2.0

//! The offline manual is usable without a profile, helpers or a native launch.

use std::process::Command;

use cageforge_cli::{Cli, ManualTopic};
use clap::{Parser, ValueEnum};

fn page(format: &str, topic: Option<&str>) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .env("CAGEFORGE_CONFIG", "do-not-open.toml")
        .args(["--color", "always", "manual"])
        .args(topic)
        .args(["--format", format])
        .output()
        .unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let page = String::from_utf8(output.stdout).unwrap();
    assert!(!page.contains('\x1b') && !page.contains("do-not-open.toml"));
    page.replace(env!("CARGO_PKG_VERSION"), "<version>")
}

#[test]
fn manual_topics_are_the_same_sections_in_both_formats() {
    #[cfg(feature = "config")]
    let examples_dir = tempfile::tempdir().unwrap();
    #[cfg(feature = "config")]
    for dir in ["reports", "out/cache", "private"] {
        std::fs::create_dir_all(examples_dir.path().join(dir)).unwrap();
    }
    for format in ["text", "man"] {
        let full = page(format, None);
        // The complete command tree depends on OS and features. Pin one reference
        // in full and check the generated command inventory on every target.
        #[cfg(all(feature = "config", target_os = "linux"))]
        insta::assert_snapshot!(format!("full_{format}"), full);
        for topic in ManualTopic::value_variants() {
            let value = topic.to_possible_value().unwrap();
            let name = value.get_name();
            let section = page(format, Some(name));
            let (header, body) = section.split_once('\n').unwrap();
            assert_eq!(full.lines().next(), Some(header));
            assert_eq!(full.matches(body).count(), 1, "{name}");
            if format == "text" {
                assert_eq!(body.lines().nth(1).unwrap(), name.to_ascii_uppercase());
                let mut examples = 0;
                for paragraph in body.split("\n\n") {
                    if paragraph.starts_with("cageforge-cli ") {
                        Cli::try_parse_from(paragraph.split_ascii_whitespace())
                            .unwrap_or_else(|error| panic!("{paragraph}\n{error}"));
                        #[cfg(feature = "config")]
                        {
                            let mut args = paragraph.split_ascii_whitespace().skip(1);
                            assert_eq!(args.next(), Some("explain"));
                            let preview = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"))
                                .current_dir(examples_dir.path())
                                .env_remove("CAGEFORGE_CONFIG")
                                .arg("explain")
                                .args(args)
                                .output()
                                .unwrap();
                            assert!(
                                preview.status.success(),
                                "{paragraph}\n{}",
                                String::from_utf8_lossy(&preview.stderr)
                            );
                        }
                        examples += 1;
                    }
                }
                assert!(examples > 0, "no command in {name}");
            }
            insta::assert_snapshot!(format!("{name}_{format}"), section);
        }
    }
}

#[test]
fn manual_unknown_topic_lists_the_public_choices() {
    let output = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"))
        .env("CAGEFORGE_CONFIG", "do-not-open.toml")
        .args(["--color", "never", "manual", "private-input"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(!message.contains("private-input"));
    for topic in ManualTopic::value_variants() {
        assert!(message.contains(topic.to_possible_value().unwrap().get_name()));
    }
    insta::assert_snapshot!("unknown_topic", message);
}
