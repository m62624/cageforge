#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if (($# == 0)); then
    java_output=$(cat)
elif (($# == 1)); then
    java_output=$(<"$1")
else
    echo "Usage: verify-output.sh [SMOKE_LOG]" >&2
    exit 64
fi

expected_target=${CAGEFORGE_JVM_EXPECTED_TARGET:-linux-x86_64}
expected_markers=(
    "native-target=$expected_target"
    'toml-validation=ok'
    'typed-errors=ok'
    'missing-preflight-grant-report=ok'
    'owner-directory-report=ok'
    'explicit-helpers=ok'
    'concurrent-instances=ok'
    'consumer-smoke=ok'
    'java-package-review=ok'
    'java-session-policy=ok'
    'kotlin-package-review=ok'
    'kotlin-session-policy=ok'
    'java-runtime-contract=ok'
    'java-gateway-timeout=ok'
    'kotlin-gateway-timeout=ok'
    'kotlin-runtime-contract=ok'
    'java-example-report=ok'
    'kotlin-example-report=ok'
    'nonzero-exit-result=ok'
    'closed-handles=ok'
    'wait-kill=ok'
    'stream-kill=ok'
    'write-kill=ok'
    'close-kill=ok'
    'async-cancel=ok'
    'stdin-eof=ok'
    'null-stdin=ok'
    'stdio-routing=ok'
)

case "$expected_target" in
    linux-*) expected_markers+=('linux-missing-command-report=ok') ;;
    macos-*) expected_markers+=('macos-program-requires-read-report=ok') ;;
esac

if [[ ${CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP:-} == 1 ]]; then
    expected_markers+=('windows-missing-setup-report=ok')
fi

for marker in "${expected_markers[@]}"; do
    grep -F "$marker" <<<"$java_output"
done
