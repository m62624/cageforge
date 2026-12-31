# SPDX-License-Identifier: Apache-2.0
# Only run inside a clean x64 Windows Sandbox. Use local copies of the
# generated installer, ZIP, MSI and the pinned previous MSI.
#requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$Artifacts,
    [Parameter(Mandatory)][string]$PreviousMsi
)

$ErrorActionPreference = 'Stop'
function Assert-InstallerTestHost {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if ($identity.Name -ne "$([Environment]::MachineName)\WDAGUtilityAccount" -or
            $env:LOCALAPPDATA -ne [Environment]::GetFolderPath('LocalApplicationData') -or
            $env:ProgramFiles -ne [Environment]::GetFolderPath('ProgramFiles') -or
            $env:CAGEFORGE_INSTALL_TEST_RUNNER -or $env:GITHUB_ACTIONS) {
            throw 'Use the disposable account inside Windows Sandbox'
        }
    } finally { $identity.Dispose() }
}

$check = @{
    Target = 'x86_64-pc-windows-msvc'
    Work = Join-Path $env:LOCALAPPDATA "Temp\Cageforge installer $([guid]::NewGuid())"
    Artifacts = (Resolve-Path -LiteralPath $Artifacts).Path
    PreviousMsi = (Resolve-Path -LiteralPath $PreviousMsi).Path
}
& "$PSScriptRoot\windows-installer-checks.ps1" @check
