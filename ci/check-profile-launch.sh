#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compatibility entry point for the guest driver pinned to the previous main.
set -euo pipefail
python3 ci/dist/prepare-native-helpers.py
exec bash ci/cli/check-profile-launch.sh
