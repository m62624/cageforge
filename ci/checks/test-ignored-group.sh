#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Select one test binary. Discover and run the same group on this target.
set -euo pipefail

group=(cargo test --locked "$@" -- --ignored --color never --format pretty)
expected=$("${group[@]}" --list | awk '/: test\r?$/ { count++ } END { print count + 0 }')

# Cargo exits successfully even when the filter selects no tests.
if (( expected == 0 )); then
    echo "No ignored tests matched: $*" >&2
    exit 1
fi

echo "Expecting $expected ignored tests from $*"
"${group[@]}" | awk -v expected="$expected" '
    { print }
    /^test result:/ {
        summaries++
        if (index($0, "test result: ok. " expected " passed; 0 failed; 0 ignored;") == 1) matched++
    }
    END {
        if (summaries != 1 || matched != 1) {
            print "Expected one successful run of all " expected " discovered tests" > "/dev/stderr"
            exit 1
        }
    }
'
