#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

mode=default
artifact_catalog_changed=false
cli_only=false
common_components=true
cli_changed=false
cli_build=false
cli_packages=false
other_changed=false
release_metadata_changed=false
linux_sandbox=false
macos_sandbox=false
windows_sandbox=false
java_binding=false
python_binding=false
shared_change=false
changed_paths=()
manual_linux=false
manual_macos=false
manual_windows=false

for label in ${PR_LABELS:-}; do
  case "$label" in
    sandbox-linux) manual_linux=true ;;
    sandbox-macos) manual_macos=true ;;
    sandbox-windows) manual_windows=true ;;
  esac
done

case "${MANUAL_SANDBOX:-none}" in
  none) ;;
  linux) manual_linux=true ;;
  macos) manual_macos=true ;;
  windows) manual_windows=true ;;
  all)
    manual_linux=true
    manual_macos=true
    manual_windows=true
    ;;
  *) echo "Unknown sandbox lane: ${MANUAL_SANDBOX}" >&2; exit 1 ;;
esac

if [[ "$FORCE_FULL" == true ]]; then
  mode=release
elif [[ "$EVENT_NAME" == "push" && "$GITHUB_REF" == "refs/heads/main" ]]; then
  mode=main
  if [[ -n "$BASE_SHA" && ! "$BASE_SHA" =~ ^0+$ ]] &&
      ! git diff --quiet "$BASE_SHA" "$HEAD_SHA" -- ci/artifacts.toml; then
    artifact_catalog_changed=true
    if git diff --quiet "$BASE_SHA" "$HEAD_SHA" -- . ':(exclude)ci/artifacts.toml'; then
      mode=artifact-catalog
      common_components=false
    fi
  fi
elif [[ "$EVENT_NAME" == "workflow_call" ]]; then
  mode=called
elif [[ "$EVENT_NAME" == "workflow_dispatch" ]]; then
  case "${MANUAL_SCOPE:-auto}" in
    full)
      mode=manual-full
      ;;
    default|auto) ;;
    *) echo "Unknown scope: ${MANUAL_SCOPE}" >&2; exit 1 ;;
  esac
else
  paths_file=$(mktemp)
  trap 'rm -f "$paths_file"' EXIT
  if [[ "$BASE_SHA" =~ ^0+$ ]]; then
    git diff-tree --no-commit-id --no-renames --name-only -z -r "$HEAD_SHA" > "$paths_file"
  else
    git diff --no-renames --name-only -z "${BASE_SHA}...${HEAD_SHA}" > "$paths_file"
  fi
  mapfile -d '' -t changed_paths < "$paths_file"
fi

case "$mode" in
  release|main|called|manual-full)
    linux_sandbox=true
    macos_sandbox=true
    windows_sandbox=true
    java_binding=true
    python_binding=true
    ;;
esac

for path in "${changed_paths[@]}"; do
  if [[ "$EVENT_NAME" == pull_request ]]; then
    case "$path" in
      .github/workflows/bin-release.yml|.github/workflows/cli-packages.yml|ci/dist/*|\
      crates/cageforge-backend-api/src/helpers*|crates/cageforge-*/src/helpers.rs|\
      crates/cageforge-*/build.rs|crates/cageforge-cli/Cargo.toml|crates/cageforge-cli/wix/*)
        cli_packages=true
        ;;
    esac
  fi
  case "$path" in
    ci/artifacts.toml)
      artifact_catalog_changed=true
      continue
      ;;
    AGENTS.md|*/AGENTS.md)
      continue
      ;;
    .github/release.yml|.github/workflows/labeler.yml)
      release_metadata_changed=true
      continue
      ;;
    crates/cageforge-cli/*)
      cli_changed=true
      if [[ "$path" == crates/cageforge-cli/Cargo.toml ]]; then cli_build=true; fi
      continue
      ;;
  esac

  other_changed=true
  case "$path" in
    .github/workflows/python-release.yml)
      python_binding=true
      ;;
    .github/workflows/jvm-release.yml)
      java_binding=true
      ;;
    .github/workflows/release.yml)
      release_metadata_changed=true
      java_binding=true
      python_binding=true
      ;;
    .github/workflows/ci.yml)
      shared_change=true
      java_binding=true
      python_binding=true
      ;;
    crates/cageforge-config/examples/build.toml)
      linux_sandbox=true
      macos_sandbox=true
      windows_sandbox=true
      ;;
    .github/workflows/native-linux-vm.yml)
      linux_sandbox=true
      ;;
    .github/workflows/*)
      shared_change=true
      ;;
    Cargo.toml|Cargo.lock|rust-toolchain|rust-toolchain.toml|.cargo/*|ci/*)
      shared_change=true
      java_binding=true
      python_binding=true
      ;;
    *) ;;
  esac

  package=""
  case "$path" in
    crates/bindings/cageforge-java/*)
      package=cageforge-java
      # The JVM adapter exercises every native backend. Select all
      # Rust native lanes before the final Java consumer stage.
      shared_change=true
      java_binding=true
      ;;
    crates/bindings/cageforge-python/*)
      package=cageforge-python
      python_binding=true
      ;;
    crates/*/*)
      package=${path#crates/}
      package=${package%%/*}
      ;;
    tools/*/*)
      package=${path#tools/}
      package=${package%%/*}
      ;;
  esac
  # The facade and portable backend dependencies feed all three native lanes.
  # Both language bindings consume the facade and its platform backends.
  case "$package" in
    cageforge|cageforge-config|cageforge-backend-api|cageforge-command|cageforge-network-proxy|cageforge-path|cageforge-policy|cageforge-policy-compose|cageforge-permissions)
      linux_sandbox=true
      macos_sandbox=true
      windows_sandbox=true
      ;;
    cageforge-linux|cageforge-bwrap) linux_sandbox=true ;;
    cageforge-macos) macos_sandbox=true ;;
    cageforge-windows) windows_sandbox=true ;;
    *) continue ;;
  esac
  java_binding=true
  python_binding=true
done

if [[ "$cli_changed" == true && "$other_changed" == true ]]; then
  # Mixed CLI and implementation changes retain the existing native coverage.
  linux_sandbox=true
  macos_sandbox=true
  windows_sandbox=true
elif [[ "$other_changed" == false ]] && (( ${#changed_paths[@]} > 0 )); then
  common_components=false
  cli_only=$cli_changed
  if [[ "$cli_only" == true ]]; then
    mode=cli-only
  elif [[ "$release_metadata_changed" == true ]]; then
    mode=release-metadata
  elif [[ "$artifact_catalog_changed" == true ]]; then
    mode=artifact-catalog
  else
    mode=agent-instructions
  fi
fi

if [[ "$shared_change" == true ]]; then
  linux_sandbox=true
  macos_sandbox=true
  windows_sandbox=true
  mode=shared
elif [[ "$mode" == default && ("$linux_sandbox" == true || "$macos_sandbox" == true || "$windows_sandbox" == true) ]]; then
  mode=native
fi

# Only the exact published tree can reuse release CI. A changed branch,
# missing evidence or an explicit sandbox label keeps the full matrix.
# Load the verifier from the trusted base. pipefail also covers a missing file.
sync_pr=false
if [[ "$EVENT_NAME" == pull_request && "${PR_BRANCH:-}" == rc/v* ]]; then
  sync_pr=true
fi
if [[ "$FORCE_FULL" != true && ( "$sync_pr" == true || "$mode" == main ) ]]; then
  if [[ "$manual_linux" == false && "$manual_macos" == false && "$manual_windows" == false ]] &&
      [[ "$sync_pr" != true || "${SAME_REPO_MAIN_PR:-}" == true ]] &&
      git diff --quiet "$BASE_SHA" "$HEAD_SHA" -- . ':(exclude)Cargo.toml' ':(exclude)Cargo.lock' &&
      git show "$BASE_SHA:ci/release/release-sync.py" |
        python3 -I - verify "$BASE_SHA" "$HEAD_SHA" "${GITHUB_SHA:-}" "${PR_BRANCH:-}"; then
    mode=release-sync
    cli_packages=false
    common_components=false
    cli_build=false
    linux_sandbox=false
    macos_sandbox=false
    windows_sandbox=false
    java_binding=false
    python_binding=false
    echo "Reusing completed release checks for the published Git tree."
  elif [[ "$sync_pr" == true ]]; then
    mode=shared
    common_components=true
    cli_only=false
    linux_sandbox=true
    macos_sandbox=true
    windows_sandbox=true
    java_binding=true
    python_binding=true
  fi
fi

[[ "$manual_linux" == true ]] && linux_sandbox=true
[[ "$manual_macos" == true ]] && macos_sandbox=true
[[ "$manual_windows" == true ]] && windows_sandbox=true
if [[ "$manual_linux" == true || "$manual_macos" == true || "$manual_windows" == true ]]; then
  mode=manual
fi

if [[ "$linux_sandbox" == true || "$macos_sandbox" == true || "$windows_sandbox" == true ]]; then
  cli_build=true
fi

{
  echo "artifact_catalog_changed=${artifact_catalog_changed}"
  echo "cli_build=${cli_build}"
  echo "cli_packages=${cli_packages}"
  echo "mode=${mode}"
  echo "cli_only=${cli_only}"
  echo "common_components=${common_components}"
  echo "release_metadata_changed=${release_metadata_changed}"
  echo "linux_sandbox=${linux_sandbox}"
  echo "macos_sandbox=${macos_sandbox}"
  echo "windows_sandbox=${windows_sandbox}"
  echo "java_binding=${java_binding}"
  echo "python_binding=${python_binding}"
} >> "$GITHUB_OUTPUT"
