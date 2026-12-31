    # SPDX-License-Identifier: Apache-2.0
    # The checksum comes from this build, even when downloading from a mirror.
    local expected
    case "$_artifact_name" in
@PINS@
        *) err "no archive digest for $_artifact_name" ;;
    esac

    local archive target binary actual
    case "$ARTIFACT_DOWNLOAD_URLS" in
        https://github.com/*) ;;
        https://*|file:///*) AUTH_TOKEN="" ;;
        *) err "use an HTTPS or local file source" ;;
    esac
    case "${TMPDIR:-/tmp}" in
        /*) ;;
        *) err "TMPDIR must be an absolute path" ;;
    esac
    # zsh leaves this function's scope before the EXIT trap runs.
    installer_stage=$(mktemp -d "${TMPDIR:-/tmp}/cageforge.XXXXXXXXXX") || err "cannot create a staging directory"
    trap 'exit 1' HUP INT TERM
    trap 'rm -rf -- "$installer_stage"' EXIT
    archive="$installer_stage/$_artifact_name"
    say "downloading $APP_NAME $APP_VERSION ($_true_arch)" >&2
    downloader "$ARTIFACT_DOWNLOAD_URLS/$_artifact_name" "$archive" || err "download failed for $_artifact_name"

    # macOS supplies shasum. Do not extract or execute anything without a match.
    if check_cmd sha256sum; then
        actual=$(sha256sum < "$archive") || err "could not hash $_artifact_name"
    elif check_cmd shasum; then
        actual=$(shasum -a 256 < "$archive") || err "could not hash $_artifact_name"
    else
        err "install sha256sum or shasum to verify $_artifact_name"
    fi
    [ "${actual%% *}" = "$expected" ] || err "SHA-256 mismatch for $_artifact_name. Download the release again."

    target=${_artifact_name#cageforge-cli-}
    case "$target" in
        *.tar.xz)
            target=${target%.tar.xz}
            ensure tar xf "$archive" --no-same-owner --strip-components 1 -C "$installer_stage"
            binary="$installer_stage/cageforge-cli"
            ;;
        *.zip)
            target=${target%.zip}
            ensure unzip -q "$archive" -d "$installer_stage"
            binary="$installer_stage/cageforge-cli.exe"
            ;;
        *) err "unsupported archive $_artifact_name" ;;
    esac
    ensure chmod +x "$binary"

    if [ -z "${CAGEFORGE_CLI_INSTALL_DIR:-}" ] && [ -n "${CARGO_DIST_FORCE_INSTALL_DIR:-}" ]; then
        export CAGEFORGE_CLI_INSTALL_DIR="$CARGO_DIST_FORCE_INSTALL_DIR"
    fi
    if [ -n "${CAGEFORGE_CLI_UNMANAGED_INSTALL:-}" ]; then
        export CAGEFORGE_CLI_DISABLE_UPDATE=1
        NO_MODIFY_PATH=1
    fi
    if [ "$NO_MODIFY_PATH" = 1 ]; then
        export CAGEFORGE_CLI_NO_MODIFY_PATH=1
    fi
    export CAGEFORGE_CLI_RECEIPT_TEMPLATE="$RECEIPT"
    # The CLI opens the controlling terminal for decisions. stdin can be the script.
    HOME="${HOME:-$(get_home)}" PATH="$user_path" "$binary" __install "$APP_VERSION" "$target" </dev/null
    local result=$?
    if [ "$result" = 42 ]; then
        err "use the PowerShell installer or MSI to update this Windows installation"
    fi
    exit "$result"
}
