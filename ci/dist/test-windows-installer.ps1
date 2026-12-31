# SPDX-License-Identifier: Apache-2.0
# Run on a disposable native Windows runner with downloaded release artifacts.
param([Parameter(Mandatory)][string]$Target)

$ErrorActionPreference = 'Stop'
$artifacts = (Resolve-Path artifacts).Path
$work = Join-Path $env:RUNNER_TEMP 'Cageforge installer test'

function Assert-InstallerTestHost {
    if ($env:CAGEFORGE_INSTALL_TEST_RUNNER -ne 'github-hosted' -or
        (Test-Path "$env:ProgramFiles\cageforge-cli\bin")) {
        throw 'Installer tests require a clean GitHub-hosted runner'
    }
}

& "$PSScriptRoot\windows-installer-checks.ps1" -Target $Target -Artifacts $artifacts -Work $work
