#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Pass a prepared checkout and an output path. Add "previous" for v0.17.0.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(realpath "$1")
out=$(realpath -m "$2")
flags=()
if [[ ${3:-} == previous ]]; then flags+=(--cfg previous); fi
cd "$root"
build=$(cargo build --locked --release -p cageforge --features config --message-format=json)
for name in cageforge sha2 libc tempfile; do
    file=$(jq -rs --arg n "$name" '[.[] | select(.reason=="compiler-artifact" and .target.name==$n) | .filenames[] | select(endswith(".rlib"))] | last' <<<"$build")
    flags+=(--extern "$name=$file")
done
while IFS= read -r dir; do flags+=(-L "dependency=$dir"); done < <(jq -r 'select(.reason=="compiler-artifact") | .filenames[] | select(endswith(".rlib") or endswith(".so")) | sub("/[^/]+$"; "")' <<<"$build" | sort -u)
rustc --edition 2024 -C opt-level=3 -L dependency="${CARGO_TARGET_DIR:-target}/release/deps" "${flags[@]}" "$here/library.rs" -o "$out"
