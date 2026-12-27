#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

root_dir=${CAGEFORGE_SOURCE_ROOT:?CAGEFORGE_SOURCE_ROOT is required}
cd "$root_dir"
export PATH=/home/ubuntu/.cargo/bin:$PATH
export RUST_BACKTRACE=1
# All feature sets and downstream example binaries share the guest disk.
# Keep debug assertions. This VM never reuses incremental build products.
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0

# Report resource evidence before the guest is shut down. A killed test
# process alone does not establish why the kernel or supervisor killed it.
report_memory_on_failure() {
    local result=$?
    if (( result != 0 )); then
        echo "--- native suite memory diagnostics (exit $result) ---" >&2
        free -m >&2 || true
        cat /proc/pressure/memory >&2 || true
        sudo journalctl -k -b --no-pager |
            grep -Ei 'out of memory|oom[-_ ]kill|killed process|invoked oom' |
            tail -n 30 >&2 || true
    fi
    return "$result"
}
trap report_memory_on_failure EXIT
free -m

python3 ci/dist/prepare-native-helpers.py
cargo fmt --all -- --check
cargo clippy -p cageforge-bwrap --all-targets --locked -- -D warnings

echo 'Running the unified facade Clippy with automatic target backend selection.'
cargo clippy -p cageforge --no-default-features --all-targets --locked -- -D warnings

echo 'Running cageforge-linux Clippy without optional features.'
cargo clippy -p cageforge-linux --no-default-features --all-targets --locked -- -D warnings
echo 'Running cageforge-linux tests without optional features.'
cargo test -p cageforge-linux --no-default-features --locked

echo 'Running cageforge-linux Clippy with bundled-bubblewrap.'
cargo clippy -p cageforge-linux --features bundled-bubblewrap --all-targets --locked -- -D warnings
echo 'Running cageforge-linux tests with bundled-bubblewrap.'
cargo test -p cageforge-linux --features bundled-bubblewrap --locked

echo 'Running cageforge-linux Clippy with all features.'
cargo clippy -p cageforge-linux --all-features --all-targets --locked -- -D warnings
echo 'Running cageforge-linux tests with all features.'
cargo test -p cageforge-linux --all-features --locked

cargo test -p cageforge --no-default-features --locked
# Run the facade with real helper snapshots inside the isolated guest.
cargo test --locked -p cageforge --features config --test launch --no-run
timeout 180 cargo test --locked -p cageforge --features config --test launch \
    linux_session_lifetime -- --ignored --exact --color never --format pretty |
    awk '{ print } /^test result: ok[.] 1 passed; 0 failed; 0 ignored;/ { passed++ } END { exit (passed != 1) }'

echo 'Running the CLI checks with the config feature.'
cargo clippy -p cageforge-cli --no-default-features --features config --all-targets --locked -- -D warnings
cargo test -p cageforge-cli --no-default-features --features config --locked
bash ci/cli/check-profile-launch.sh
cargo doc -p cageforge-cli --no-default-features --features config --no-deps --locked

echo 'Running the CLI checks with the bundled Bubblewrap feature.'
cargo clippy -p cageforge-cli --no-default-features --features linux-bundled-bubblewrap --all-targets --locked -- -D warnings
# Only the bundled feature builds the 20-launch case. Run it separately.
cargo test -p cageforge-cli --no-default-features --features linux-bundled-bubblewrap --locked -- --skip service_startup_trace_preserves_config_read_outcomes
cargo test -p cageforge-cli --no-default-features --features linux-bundled-bubblewrap --locked --test cli service_startup_trace_preserves_config_read_outcomes -- --exact --color never --format pretty |
    awk '{ print } /^test result: ok[.] 1 passed; 0 failed; 0 ignored;/ { passed++ } END { exit (passed != 1) }'
cargo doc -p cageforge-cli --no-default-features --features linux-bundled-bubblewrap --no-deps --locked

# The profile launch hook produced the standalone Rust and facade reports.
# The bundled CLI integration tests produced and checked the TOML reports.
python3 ci/cli/check-evidence.py --os linux --emit-guest target/api-coverage
