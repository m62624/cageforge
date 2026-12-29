# SPDX-License-Identifier: Apache-2.0

# Always start fresh. Runner temp directories can grant write access to other
# users, and Python 3.10 on Windows ignores mkdir(mode=0o700).
param([Parameter(Mandatory = $true)][string] $Directory)

$ErrorActionPreference = 'Stop'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$path = (New-Item -ItemType Directory -Path $Directory).FullName
icacls.exe $path /inheritance:r /grant:r "*${sid}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
if ($LASTEXITCODE) { throw "Could not restrict write access to $path" }
icacls.exe $path /setowner "*$sid"
if ($LASTEXITCODE) { throw "Could not assign the current user as owner of $path" }
