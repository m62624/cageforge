#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

python3 ci/cli/test_config_evidence.py
python3 ci/dist/prepare-native-helpers.py
export RUSTDOCFLAGS="-D warnings"
cli=(--locked -p cageforge-cli --no-default-features)
cargo fmt -p cageforge-cli -- --check
cargo clippy "${cli[@]}" --all-targets -- -D warnings
cargo test "${cli[@]}" --lib
cargo test "${cli[@]}" --test cli manual::manual_examples_export_toml_offline -- --exact --color never --format pretty |
    awk '{ print } /^test result: ok[.] 1 passed; 0 failed; 0 ignored;/ { passed++ } END { exit (passed != 1) }'
cargo clippy "${cli[@]}" --features config --all-targets -- -D warnings
cargo test "${cli[@]}" --features config
cargo doc "${cli[@]}" --features config --no-deps
python3 ci/checks/crate_boundaries.py --cli none config

# Native Linux CLI tests run inside the disposable guest. Keep the concurrent
# service fixture separate from the remaining bundled tests, as in the full suite.
if [[ "$(uname -s)" == Linux ]]; then
    CAGEFORGE_CLI_ONLY=1 bash ci/cli/check-profile-launch.sh
    bundled=("${cli[@]}" --features linux-bundled-bubblewrap)
    service_test=service_startup_trace_preserves_config_read_outcomes
    cargo clippy "${bundled[@]}" --all-targets -- -D warnings
    cargo test "${bundled[@]}" -- --skip "$service_test"
    cargo test "${bundled[@]}" --test cli "$service_test" -- --exact --color never --format pretty |
        awk '{ print } /^test result: ok[.] 1 passed; 0 failed; 0 ignored;/ { passed++ } END { exit (passed != 1) }'
    cargo doc "${bundled[@]}" --no-deps
fi
