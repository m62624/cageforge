#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# Local archives can be flat. GitHub source archives have a wrapper directory.
# Never select a sibling such as specs/ by directory enumeration order.
base=${1:?source directory is required}
if [[ -f "$base/Cargo.toml" && ! -L "$base/Cargo.toml" ]]; then
    printf '%s\n' "$base"
    exit 0
fi

shopt -s nullglob dotglob
roots=()
for manifest in "$base"/*/Cargo.toml; do
    parent=${manifest%/*}
    if [[ -f "$manifest" && ! -L "$manifest" && ! -L "$parent" ]]; then
        roots+=("$parent")
    fi
done
if (( ${#roots[@]} != 1 )); then
    echo "expected one source workspace, found ${#roots[@]}" >&2
    exit 65
fi
printf '%s\n' "${roots[0]}"
