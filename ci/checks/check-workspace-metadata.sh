#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

python3 - <<'PYTHON'
import tomllib
from pathlib import Path

workspace = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["workspace"]
if workspace.get("resolver") != "3":
    raise SystemExit('Set resolver = "3" in the root [workspace] table.')
PYTHON

metadata=$(cargo metadata --locked --no-deps --format-version 1)

jq --exit-status '
  (.packages[] | select(.name == "cageforge-backend-api")) as $reference
  | (.packages | map({key: .name, value: .version}) | from_entries) as $versions
  | all(.packages[];
      .repository == $reference.repository
      and .rust_version == $reference.rust_version
      and .readme != null)
  and ([.packages[] | select(.publish == []) | .name]
       == ["cageforge-bindings-core", "cageforge-java", "cageforge-python", "cageforge-upstream-review"])
  and ([.packages[] | select(any(.dependencies[]; .name == "cageforge-bindings-core")) | .name] | sort
       == ["cageforge-java", "cageforge-python"])
  and (.packages[] | select(.name == "cageforge-bindings-core")
       | ([.targets[] | select(.kind != ["test"]) | .crate_types[]] == ["lib"])
       and ([.dependencies[] | select(.name | startswith("cageforge")) | .name] == ["cageforge"]))
  and all(.packages[];
      all(.dependencies[];
          if (.source == null and (.name | startswith("cageforge-")))
          then (.path != null and .req == ("^" + $versions[.name]))
          else true
          end))
' <<<"$metadata" >/dev/null
