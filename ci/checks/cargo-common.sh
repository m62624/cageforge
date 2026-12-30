#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Invoke Cargo for the same common-component packages in every CI check.
set -euo pipefail

command=${1:?expected a Cargo subcommand}
shift
packages=(
    -p cageforge-backend-api
    -p cageforge
    -p cageforge-bindings-core
    -p cageforge-command
    -p cageforge-config
    -p cageforge-network-proxy
    -p cageforge-path
    -p cageforge-policy
    -p cageforge-policy-compose
    -p cageforge-permissions
    -p cageforge-upstream-review
    -p cageforge-cli
)
exec cargo "$command" "${packages[@]}" "$@"
