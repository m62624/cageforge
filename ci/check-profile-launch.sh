#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# An empty filter result must not pass as native execution.
cargo test --locked -p cageforge-cli --no-default-features --features config --test cli native_launch::command_and_facade -- --ignored --exact --color never --format pretty |
    awk '{ print } /^test result: ok[.] 1 passed; 0 failed; 0 ignored;/ { passed++ } END { exit (passed != 1) }'
