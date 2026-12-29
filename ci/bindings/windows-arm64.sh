#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run in the existing Windows 11 integration job after both receivers are
# installed. The three consumers share that setup and the same child binary.
set -euo pipefail
shopt -s nullglob

target=aarch64-pc-windows-msvc
helpers="target/native-helpers/helpers-$target"
# Use forward slashes for Bash globs and Windows tools alike.
temp=$(cygpath -m "$RUNNER_TEMP")
evidence="$temp/api-coverage"
jvm=crates/bindings/cageforge-java/jvm
fixture="$jvm/smoke/build/fixtures/binding-process.exe"
if [[ "$RUNNER_ARCH" != ARM64 || "$(rustc --print host-tuple | tr -d '\r')" != "$target" ]]; then
    echo "Expected a native ARM64 Windows toolchain" >&2
    exit 1
fi
# stage_binding.py prepare checked this revision against the checkout.
CAGEFORGE_REVISION=$(cat "$helpers/commit")
export CAGEFORGE_REVISION

run_jvm() {
    java -XshowSettings:properties -version 2>&1 | grep -E '^[[:space:]]*os[.]arch = aarch64[[:space:]]*$'
    cargo build --locked --release -p cageforge-java --no-default-features
    export CAGEFORGE_JVM_EXPECTED_TARGET=windows-aarch64 CAGEFORGE_JVM_EXPECTED_BACKEND=mxc
    python ci/dist/stage_binding.py java
    # Restrict Gradle toolchain discovery to the JDK whose architecture we checked.
    local args=(--no-daemon -Porg.gradle.java.installations.auto-detect=false
        -Porg.gradle.java.installations.auto-download=false -Porg.gradle.java.installations.fromEnv=JAVA_HOME)
    gradle "${args[@]}" -p "$jvm" jar -PnativeResourcesDir=build/native
    local jars=("$jvm"/build/libs/cageforge-java-*.jar)
    [[ ${#jars[@]} == 1 ]]
    python ci/dist/check-binding-resources.py --target "$target" --helpers "$helpers" "${jars[0]}"
    python ci/bindings/check-jvm-api.py "${jars[0]}" --evidence-dir "$evidence"

    local log="$temp/arm64-jvm.log"
    pwsh -NoProfile -NonInteractive -File ci/bindings/windows-private-dir.ps1 "$temp/arm64-native"
    gradle "${args[@]}" -p "$jvm/smoke" run installDist -PnativeCache="$temp/arm64-native" 2>&1 | tee "$log"
    bash ci/vm/suites/java/verify-output.sh "$log"
    python ci/bindings/jvm-examples.py --verify "$log" --jar "${jars[0]}" \
        --process "$fixture" --evidence-dir "$evidence"
    python -I - "$target" "$fixture" <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, str(Path("ci/dist").resolve()))
from native import verify_architecture

verify_architecture(sys.argv[1], sys.argv[2], Path(sys.argv[2]).read_bytes())
PY
}

run_python() {
    local variant=$1
    local base="$temp/arm64-$variant"
    local py="$base/venv/Scripts/python.exe"
    python -I -c 'import sysconfig; assert sysconfig.get_platform() == "win-arm64", sysconfig.get_platform()'
    pwsh -NoProfile -NonInteractive -File ci/bindings/windows-private-dir.ps1 "$base"
    python -m venv "$base/venv"
    "$py" -m pip install --upgrade pip
    "$py" -m pip install 'maturin>=1.14,<2'
    cp LICENSE NOTICE THIRD_PARTY_NOTICES.md crates/bindings/cageforge-python/
    (
        cd crates/bindings/cageforge-python
        "$base/venv/Scripts/maturin.exe" build --locked --release --out "$base/dist" -i "$py"
    )
    local wheels=("$base"/dist/*.whl)
    [[ ${#wheels[@]} == 1 ]]
    "$py" ci/dist/check-binding-resources.py --target "$target" --helpers "$helpers" "${wheels[0]}"
    "$py" -m pip install --no-index --no-deps "${wheels[0]}"
    "$py" -I ci/bindings/python-consumer.py --variant "$variant" \
        --evidence-dir "$evidence" "${wheels[0]}"
    "$py" -I - <<'PY'
from cageforge import WindowsSetup, native_target

assert native_target() == "windows-aarch64"
status = WindowsSetup.status(uses_proxy=True)
assert status.selected_backend == "mxc" and set(status.installed_backends) == {"acl", "mxc"}
PY
    "$py" -I ci/bindings/windows-maintenance.py "$fixture" "$temp/arm64-native"
    "$py" -I ci/bindings/python-examples.py --native "$base/dist" --variant "$variant" \
        --process "$fixture" --evidence-dir "$evidence"
}

case "${1:-}" in
    jvm) run_jvm ;;
    abi3|free_threaded) run_python "$1" ;;
    *) echo "Expected jvm, abi3 or free_threaded" >&2; exit 64 ;;
esac
