# SPDX-License-Identifier: Apache-2.0
# Configure only the disposable CI sandbox account and the test-owned file.
param(
    [Parameter(Mandatory)][ValidateSet('Prepare', 'Restore')][string]$Action,
    [Parameter(Mandatory)][string]$FixturePath
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'This fixture requires the disposable GitHub-hosted Windows job.'
}

# The native setup derives the offline account name from its owner SID.
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$digest = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($owner.ToUpperInvariant()))
$name = 'CgfOff_' + [Convert]::ToHexString($digest).Substring(0, 12).ToLowerInvariant()
$account = Get-LocalUser -Name $name
$user = "/user:$env:COMPUTERNAME\$name"
$subcategory = '/subcategory:{0cce921d-69ae-11d9-bed3-505054503030}'
if ($Action -eq 'Restore') {
    # Prepare verified that this test account had no pre-existing per-user policy.
    & auditpol.exe /remove $user
    if ($LASTEXITCODE -ne 0) { throw "Removing test per-user audit policy failed: $LASTEXITCODE" }
    return
}
$users = & auditpol.exe /list /user /v
if ($LASTEXITCODE -ne 0 -or (($users -join ' ') -match [regex]::Escape($account.SID.Value))) {
    throw 'Cannot establish that the disposable account has no per-user audit policy.'
}
$acl = Get-Acl -LiteralPath $FixturePath -Audit
$acl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new($account.SID, 'ReadData', 'Failure'))
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($account.SID, 'ReadData', 'Deny'))
Set-Acl -LiteralPath $FixturePath -AclObject $acl
& auditpol.exe /set $user /include $subcategory /failure:enable
if ($LASTEXITCODE -ne 0) { throw "Enabling the test account's file-failure audit failed: $LASTEXITCODE" }
