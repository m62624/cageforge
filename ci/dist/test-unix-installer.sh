#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

target=$1
artifacts="$PWD/artifacts"
work=$(cd "$(mktemp -d)" && pwd -P)
tar -xJf "$artifacts/cageforge-cli-$target.tar.xz" -C "$work"
archive_cli="$work/cageforge-cli-$target/cageforge-cli"
python3 ci/dist/test-unix-installations.py "$target" "$artifacts" "$archive_cli"
if [[ "$(uname -s)" == Darwin ]]; then
    HOMEBREW_DEVELOPER=1 HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 \
        brew ruby ci/dist/check-homebrew-manual.rb "$work/cageforge-cli-$target/cageforge-cli" "$artifacts/cageforge-cli.rb"
fi
export CAGEFORGE_CLI_DOWNLOAD_URL="file://$artifacts"
export CAGEFORGE_CLI_INSTALL_DIR="$work/install"
export CAGEFORGE_CLI_NO_MODIFY_PATH=1
export XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config"
export HOME="$work/home"
mkdir -p "$HOME"
sh "$artifacts/cageforge-cli-installer.sh"
cli="$CAGEFORGE_CLI_INSTALL_DIR/bin/cageforge-cli"
cmp "$cli" "$archive_cli"
"$cli" manual --format man > "$work/cageforge-cli.1"
test -s "$work/cageforge-cli.1"
cd "$work"
# Both entry points must work on a clean host. Inspect only the disposable
# user's directory and check that no read-only operation prepared the cache.
cache=$("$cli" --diagnostic-format=json helpers status | python3 -c '
import json, sys
from pathlib import Path
status = json.load(sys.stdin)
path = Path(status["directory"])
assert status["installed"] is False and path.is_relative_to(Path.cwd())
assert path.name == sys.argv[1] and path.parent.name == sys.argv[2]
print(path)
' "$target" "$("$cli" --version | awk '{print $2}')")
if "$cli" helpers verify || "$cli" doctor; then
    echo "Expected an absent helper cache before first use" >&2
    exit 1
fi
test ! -e "$cache"
"$cli" check -- /bin/echo checked
"$cli" helpers verify
# Removing and restoring a helper cache must preserve unrelated files.
printf 'preserve' > "$cache/unrelated"
identity=$(ls -i "$cache/manifest.json")
test "$("$cli" run -- /bin/echo installed)" = installed
test "$(ls -i "$cache/manifest.json")" = "$identity"
cp "$cache/manifest.json" "$cache/.cageforge-pending.json"
if "$cli" helpers verify; then
    echo "Accepted an interrupted helper transaction" >&2
    exit 1
fi
"$cli" helpers embedded --replace
"$cli" helpers verify
"$cli" helpers remove --yes
test ! -e "$cache/manifest.json"
test "$(cat "$cache/unrelated")" = preserve
test "$("$archive_cli" run -- /bin/echo archive)" = archive
"$archive_cli" helpers verify
"$cli" helpers remove --yes
if [[ "$target" == *-linux-gnu ]]; then
    # Restore and run with no system bwrap on PATH.
    export PATH="$CAGEFORGE_CLI_INSTALL_DIR/bin"
fi
test "$("$cli" run -- /bin/echo restored)" = restored
"$cli" helpers verify
test "$(< "$cache/unrelated")" = preserve
