#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root_dir"

release_workflow=.github/workflows/release.yml

python3 ci/dist/test-install-dist.py

# Check the matrix cargo-dist will hand to Actions, including its build host.
plan=$(dist plan --output-format=json)
python3 ci/dist/check-dist.py --plan /dev/stdin <<<"$plan"
# Plan the candidate before its Git tag exists, exactly as the release does.
tag=$(jq -er '.announcement_tag' <<<"$plan")
dist plan --tag="$tag" --output-format=json | python3 ci/dist/check-dist.py --plan /dev/stdin
# Simulated dist builds skip the custom Windows archive writer.
python3 ci/dist/test-windows-dist.py <<<"$plan"
jq --exit-status '
    [.ci.github.artifacts_matrix.include[] as $job | $job.targets[] |
        select(endswith("-apple-darwin")) | [., $job.runner, $job.host]] | sort == [
        ["aarch64-apple-darwin", "macos-26", "aarch64-apple-darwin"],
        ["x86_64-apple-darwin", "macos-26-intel", "x86_64-apple-darwin"]
    ]
' <<<"$plan" >/dev/null || { echo "unexpected cargo-dist macOS release matrix" >&2; exit 1; }

jq --exit-status '
    [.ci.github.artifacts_matrix.include[] as $job | $job.targets[] |
        select(endswith("-pc-windows-msvc")) | [., $job.runner, $job.host]] | sort == [
        ["aarch64-pc-windows-msvc", "windows-11-arm", "aarch64-pc-windows-msvc"],
        ["x86_64-pc-windows-msvc", "windows-2025", "x86_64-pc-windows-msvc"]
    ]
' <<<"$plan" >/dev/null || { echo "unexpected cargo-dist Windows release matrix" >&2; exit 1; }

# Build and execute the bundled fallback on the same glibc baseline as the CLI.
jq --exit-status '
    [.ci.github.artifacts_matrix.include[] as $job | $job.targets[] |
        select(endswith("-unknown-linux-gnu")) | [., $job.runner]] | sort == [
        ["aarch64-unknown-linux-gnu", "ubuntu-22.04-arm"],
        ["x86_64-unknown-linux-gnu", "ubuntu-22.04"]
    ]
' <<<"$plan" >/dev/null || { echo "unexpected cargo-dist Linux release matrix" >&2; exit 1; }

# A renamed target or archive would break the later Actions downloads.
for mutation in '.ci.github.artifacts_matrix.include[0].targets = ["missing"]' \
                '.artifacts["cageforge-cli-installer.ps1"].install_hint = "wrong-command"' \
                '.releases[0].artifacts[0] = "wrong-name.zip"'; do
    if jq "$mutation" <<<"$plan" | python3 ci/dist/check-dist.py --plan /dev/stdin 2>/dev/null; then
        echo "accepted an inconsistent dist plan: $mutation" >&2
        exit 1
    fi
done

# Check cargo-dist's real formula template without publishing. Keep
# simulated archives outside the real distribution directory.
(
    export CARGO_TARGET_DIR
    CARGO_TARGET_DIR=$(mktemp -d)
    trap 'rm -rf -- "$CARGO_TARGET_DIR"' EXIT
    # Include the plan manifest as the release job does when it merges artifacts.
    mkdir -p "$CARGO_TARGET_DIR/distrib"
    printf '%s\n' "$plan" > "$CARGO_TARGET_DIR/distrib/plan-dist-manifest.json"
    dist build --artifacts=lies --output-format=json > "$CARGO_TARGET_DIR/dist-manifest.json"
    python3 ci/dist/test-installers.py "$CARGO_TARGET_DIR/dist-manifest.json"
    python3 ci/dist/installers.py "$CARGO_TARGET_DIR/dist-manifest.json"
    grep -Fq 'python3 ci/dist/installers.py dist-manifest.json' .github/workflows/cli-packages.yml
    verify_dist=(python3 ci/dist/check-dist.py "$CARGO_TARGET_DIR/distrib" "$CARGO_TARGET_DIR/dist-manifest.json" --simulated)
    "${verify_dist[@]}"

    # Check the draft gate with the same metadata fields reported by gh release view.
    draft="$CARGO_TARGET_DIR/draft"
    mkdir "$draft"
    asset=cageforge-helpers-x86_64-pc-windows-msvc.zip
    printf 'example' > "$draft/$asset"
    digest=$(sha256sum "$draft/$asset" | cut -d ' ' -f1)
    jq -n --arg name "$asset" --arg digest "sha256:$digest" \
        '{isDraft:true,assets:[{name:$name,state:"uploaded",size:7,digest:$digest}]}' > "$draft.json"
    python3 ci/dist/check-dist.py --draft "$draft" "$draft.json"
    for mutation in '.assets=[]' '.assets[0].digest="sha256:bad"' '.assets[0].size=1' \
                    '.assets[0].state="new"' '.isDraft=false'; do
        if jq "$mutation" "$draft.json" | python3 ci/dist/check-dist.py --draft "$draft" /dev/stdin 2>/dev/null; then
            echo "accepted an invalid draft release: $mutation" >&2
            exit 1
        fi
    done

    # A valid CLI alone used to pass CI while setup and the command runner were missing.
    installer="$CARGO_TARGET_DIR/distrib/cageforge-cli-installer.ps1"
    cp "$installer" "$CARGO_TARGET_DIR/installer.ps1"
    sed -i 's/cageforge-windows-setup.exe/missing.exe/g' "$installer"
    if "${verify_dist[@]}" >"$CARGO_TARGET_DIR/error" 2>&1; then
        echo "accepted a broken PowerShell binary list" >&2
        exit 1
    fi
    grep -Fq 'Wrong archive or binaries' "$CARGO_TARGET_DIR/error"
    mv "$CARGO_TARGET_DIR/installer.ps1" "$installer"

    expected="$CARGO_TARGET_DIR/distrib/cageforge-cli.rb"
    cp "$expected" "$CARGO_TARGET_DIR/original.rb"

    # A missing or ambiguous upload must fail before changing the formula.
    for count in 0 2; do
        jq -n --arg file "$expected" --argjson count "$count" \
            '{upload_files: [range($count) | $file]}' > "$CARGO_TARGET_DIR/invalid.json"
        if ruby ci/dist/homebrew-manual.rb "$CARGO_TARGET_DIR/invalid.json" 2>"$CARGO_TARGET_DIR/error"; then
            echo "unexpected success for $count formula uploads" >&2
            exit 1
        fi
        grep -Fq "Expected one cageforge-cli.rb in upload_files, got $count" "$CARGO_TARGET_DIR/error"
        cmp "$expected" "$CARGO_TARGET_DIR/original.rb"
    done

    formula=$(ruby ci/dist/homebrew-manual.rb "$CARGO_TARGET_DIR/dist-manifest.json")
    [[ "$formula" -ef "$expected" ]]
    ruby -c "$formula"
    grep -Fq 'cageforge-cli.1' "$formula"
    grep -Fxq '  test do' "$formula"
    if grep -Eq 'BINARY_ALIASES|target_triple|install_binary_aliases!' "$formula"; then
        echo "unexpected alias helpers in the alias-free Homebrew formula" >&2
        exit 1
    fi
    diff <(grep -E ' (url|sha256) "' "$CARGO_TARGET_DIR/original.rb") <(grep -E ' (url|sha256) "' "$formula")
    for target in {aarch64,x86_64}-{apple-darwin,unknown-linux-gnu}; do
        grep -Fq "cageforge-cli-$target.tar.xz" "$formula"
    done
    grep -Fq 'ruby ci/dist/homebrew-manual.rb dist-manifest.json' .github/workflows/cli-packages.yml
)

# Keep PyPI keyless and verify that every registry publication shares the
# complete tested-artifact gate instead of waiting on another registry.
publish_block="$(awk '
    /^  publish-python:/ { inside=1; print; next }
    inside && /^  [[:alnum:]_-]+:/ { exit }
    inside { print }
' "$release_workflow")"
grep -F -- 'id-token: write' <<<"$publish_block" >/dev/null
grep -F -- 'pypa/gh-action-pypi-publish@release/v1' <<<"$publish_block" >/dev/null
grep -F -- 'packages-dir: dist' <<<"$publish_block" >/dev/null
grep -F -- 'skip-existing: true' <<<"$publish_block" >/dev/null

registry_needs='needs: [prepare, ready]'
for job in publish-jvm publish-python publish-crates; do
    block="$(awk -v job="$job" '
        $0 == "  " job ":" { inside=1; print; next }
        inside && /^  [[:alnum:]_-]+:/ { exit }
        inside { print }
    ' "$release_workflow")"
    grep -F -- "$registry_needs" <<<"$block" >/dev/null
    needs_line="$(grep -F -- 'needs:' <<<"$block")"
    if grep -Eq 'publish-(jvm|python|crates)' <<<"$needs_line"; then
        echo "$job must not wait for another registry publication" >&2
        exit 1
    fi
done

# Local Gradle builds and the JVM smoke consumer must follow the workspace
# version; a stale 0.2.x fallback would publish or consume the wrong artifact.
if grep -F -- 'orElse("0.2.0")' \
    crates/bindings/cageforge-java/jvm/build.gradle.kts \
    crates/bindings/cageforge-java/jvm/smoke/build.gradle.kts >/dev/null; then
    echo "JVM build scripts contain a stale 0.2.0 fallback" >&2
    exit 1
fi
