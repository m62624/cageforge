#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Both the PR planner and the release planner run on hosted x86_64 Linux.
version=$(cargo metadata --no-deps --locked --format-version 1 | jq -er '.metadata.dist["cargo-dist-version"]')
archive=cargo-dist-x86_64-unknown-linux-gnu.tar.xz
sha256=7fee44ff3ff71ed0064b32d4ec62fee6b58bd37c5887b12a86aedddc5af0c7b5
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
curl --fail --location --retry 3 --output "$archive" \
    "https://github.com/axodotdev/cargo-dist/releases/download/v$version/$archive"
echo "$sha256  $archive" | sha256sum --check
tar -xf "$archive" "${archive%.tar.xz}/dist"
install -Dm755 "${archive%.tar.xz}/dist" "${CARGO_HOME:-$HOME/.cargo}/bin/dist"
