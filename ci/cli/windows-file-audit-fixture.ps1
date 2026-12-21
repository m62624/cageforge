# SPDX-License-Identifier: Apache-2.0
# Configure only the disposable CI sandbox account and the test-owned file.
param(
    [Parameter(Mandatory)][ValidateSet('Prepare', 'Restore', 'Inspect')][string]$Action,
    [Parameter(Mandatory)][string]$FixturePath,
    [uint32]$FixturePid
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
if ($Action -eq 'Inspect') {
    # Independent control on a single temporary file. Only aggregate matches
    # leave this test; Security event payloads stay on the disposable runner.
    $fixture = [IO.Path]::GetFullPath($FixturePath)
    if (Test-Path -LiteralPath $fixture -PathType Leaf) {
        $sacl = (Get-Acl -LiteralPath $fixture -Audit).GetAuditRules($true, $true, [Security.Principal.SecurityIdentifier])
        $rules = @($sacl | Where-Object {
            $_.IdentityReference -eq $account.SID -and ($_.AuditFlags -band [Security.AccessControl.AuditFlags]::Failure)
        })
        Write-Output ("Audit control: fixture failure rules for sandbox account={0}" -f $rules.Count)
    }
    $policyRows = & auditpol.exe /get $user $subcategory /r
    if ($LASTEXITCODE -ne 0) { throw "Reading test per-user audit policy failed: $LASTEXITCODE" }
    $policy = $policyRows | ConvertFrom-Csv | Select-Object -First 1
    Write-Output ("Audit control: account inclusion={0}, exclusion={1}" -f $policy.'Inclusion Setting', $policy.'Exclusion Setting')
    $query = @{
        LogName = 'Security'
        ProviderName = 'Microsoft-Windows-Security-Auditing'
        Id = 4656
        ObjectName = $fixture
        StartTime = (Get-Date).AddMinutes(-5)
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $events = @(try {
            Get-WinEvent -FilterHashtable $query -MaxEvents 64 -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        })
        $expected = @($events | Where-Object {
            $xml = [xml]$_.ToXml()
            $fields = @{}
            foreach ($entry in $xml.Event.EventData.Data) { $fields[$entry.Name] = $entry.'#text' }
            $fields.ProcessId -and [Convert]::ToUInt32($fields.ProcessId, 16) -eq $FixturePid -and
                $fields.ObjectType -eq 'File' -and ($_.Keywords -band [long]0x0010000000000000)
        })
        if ($expected.Count -gt 0 -or $timer.ElapsedMilliseconds -ge 3000) { break }
        Start-Sleep -Milliseconds 200
    } while ($true)
    Write-Output ("Audit control: exact file records={0}; matching fixture PID, file type and failure={1}" -f $events.Count, $expected.Count)
    if ($expected.Count -gt 0) {
        # Verify the native predicate against one identified test record. No
        # payload or account identifier is included in diagnostic output.
        $event = $expected[0]
        $fields = @{}
        foreach ($entry in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$entry.Name] = $entry.'#text' }
        $observedLogon = [Convert]::ToUInt64($fields.SubjectLogonId, 16)
        $id = $event.RecordId
        $nativeFilter = "*[System[EventRecordID=$id and band(Keywords,4503599627370496)]] and *[EventData[Data[@Name='ProcessId']='0x{0:x}' and Data[@Name='SubjectLogonId']='0x{1:x}' and Data[@Name='ObjectType']='File']]" -f $FixturePid, $observedLogon
        try {
            $null = Get-WinEvent -LogName Security -FilterXPath $nativeFilter -MaxEvents 1 -ErrorAction Stop
            Write-Output 'Audit control: native identity and keyword predicate matched'
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            Write-Output 'Audit control: native identity and keyword predicate missed the identified record'
        }
    }
    return
}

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
# Earlier launches already enrolled settings.ini. Change only its audit
# rules and check that the managed access descriptor survives byte for byte.
$allowed = [IO.FileInfo]::new((Join-Path (Split-Path -LiteralPath $FixturePath) 'settings.ini'))
$access = [Security.AccessControl.AccessControlSections]::Access
$before = [IO.FileSystemAclExtensions]::GetAccessControl($allowed, $access)
$readAcl = [IO.FileSystemAclExtensions]::GetAccessControl($allowed, [Security.AccessControl.AccessControlSections]::Audit)
$readAcl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new($account.SID, 'ReadData', 'Success'))
[IO.FileSystemAclExtensions]::SetAccessControl($allowed, $readAcl)
$after = [IO.FileSystemAclExtensions]::GetAccessControl($allowed, $access)
if ([Convert]::ToHexString($before.GetSecurityDescriptorBinaryForm()) -cne
    [Convert]::ToHexString($after.GetSecurityDescriptorBinaryForm())) {
    throw 'Installing the success audit rule changed the managed access descriptor.'
}
& auditpol.exe /set $user /include $subcategory /success:enable /failure:enable
if ($LASTEXITCODE -ne 0) { throw "Enabling the test account's file-failure audit failed: $LASTEXITCODE" }
# Include handle requests for the same disposable account. Restore removes
# both settings after the run. Roll back file auditing if this setup fails.
& auditpol.exe /set $user /include '/subcategory:{0cce9223-69ae-11d9-bed3-505054503030}' /success:enable /failure:enable
if ($LASTEXITCODE -ne 0) {
    $handleError = $LASTEXITCODE
    & auditpol.exe /remove $user
    throw "Enabling the test account's handle audit failed: $handleError"
}
