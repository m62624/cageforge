#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# An empty filter result must not pass as native execution.
cargo test --locked -p cageforge-cli --no-default-features --features config --test cli native_launch::command_and_facade -- --ignored --exact --color never --format pretty |
    awk '{ print } /^test result: ok[.] 1 passed; 0 failed; 0 ignored;/ { passed++ } END { exit (passed != 1) }'

# Exercise the provisioned engine even if the host's auto selection changes.
if [[ "${OS:-}" == Windows_NT ]]; then
    # The Temp adapter is compiled separately from the facade by build.rs.
    adapter_tests="${CARGO_TARGET_DIR:-target}/debug/windows-temp-tests.exe"
    rustc --edition=2024 --test -Ctarget-feature=+crt-static crates/cageforge/src/temp/windows_entry.rs -o "$adapter_tests"
    "$adapter_tests"
    backend=()
    case "${WINDOWS_SUITE:-}" in
        server) backend=(--backend acl) ;;
        psec) backend=(--backend mxc) ;;
    esac
    python ci/cli/standard_streams.py "${CARGO_TARGET_DIR:-target}/debug/cageforge-cli.exe" "${backend[@]}"
else
    python3 ci/cli/standard_streams.py "${CARGO_TARGET_DIR:-target}/debug/cageforge-cli"
fi

# The trusted native Linux VM calls this hook from the revision under test.
# All native examples stay inside its network-isolated guest.
if [[ "$(uname -s)" == Linux && -n "${CAGEFORGE_SOURCE_ROOT:-}" && -z "${CAGEFORGE_CLI_ONLY:-}" ]]; then
    # The trusted launcher can still use full debug info for the preceding
    # backend matrix. Reclaim only its guest-local debug build if space is low.
    if [[ "$CAGEFORGE_SOURCE_ROOT" == "$PWD" && -f /mnt/cageforge-source/source_archive ]] &&
        (( $(df -Pk . | awk 'END { print $4 }') < 6 * 1024 * 1024 )); then
        cargo clean --target-dir "$PWD/target" --profile dev
    fi
    export CAGEFORGE_REVISION
    CAGEFORGE_REVISION=$(python3 ci/cli/config_evidence.py --revision)
    export CAGEFORGE_CLI_EVIDENCE_DIR="$PWD/target/api-coverage"
    python3 ci/bindings/rust-consumers.py --offline --run-examples --evidence-dir "$CAGEFORGE_CLI_EVIDENCE_DIR"
    python3 ci/api/facade.py --offline --evidence-dir "$CAGEFORGE_CLI_EVIDENCE_DIR"
    python3 ci/cli/check-evidence.py --os linux --guest-rust "$CAGEFORGE_CLI_EVIDENCE_DIR"
fi
