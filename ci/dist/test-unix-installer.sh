#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

target=$1
artifacts="$PWD/artifacts"
work=$(cd "$(mktemp -d)" && pwd -P)
if [[ "$(uname -s)" == Darwin ]]; then
    tar -xJf "$artifacts/cageforge-cli-$target.tar.xz" -C "$work"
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
tar -xJf "$artifacts/cageforge-cli-$target.tar.xz" -C "$work"
cmp "$cli" "$work/cageforge-cli-$target/cageforge-cli"
"$cli" helpers embedded
"$cli" helpers verify
"$cli" manual --format man > "$work/cageforge-cli.1"
test -s "$work/cageforge-cli.1"
cd "$work"
test "$("$cli" run -- /bin/echo installed)" = installed
"$cli" helpers remove --yes
if [[ "$target" == *-linux-gnu ]]; then
    # Restore and run with no system bwrap on PATH.
    export PATH="$CAGEFORGE_CLI_INSTALL_DIR/bin"
fi
test "$("$cli" run -- /bin/echo restored)" = restored
