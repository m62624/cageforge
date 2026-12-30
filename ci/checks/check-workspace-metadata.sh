#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

exec python3 "$(dirname "$0")/crate_boundaries.py"
