$ErrorActionPreference='Stop'
if($env:USERNAME -ne 'WDAGUtilityAccount' -or !(Test-Path 'C:\PR56Compared\pr')){throw 'Run in PR56 network Sandbox'}
$stage='C:\CageforgePR56Native'
$created=$false
$id = [guid]::NewGuid().ToString('N')

$dir = 'C:\Program Files\CageforgePeerHttpPR56'
$app = Join-Path $dir 'peer-http.exe'
$launcher = Join-Path $dir 'launcher.exe'
$ruleName = "PR56-peer-$id"
$ownsDir = $false
$ownsRule = $false
$ownsPeer = $false

$log="C:\PR56NetOutput\proxy-route-mismatch-$([guid]::NewGuid().ToString('N')).log"
function Note($value){Add-Content -LiteralPath $log -Value $value -Encoding UTF8}
try{
    Note 'confined system curl; private peer-to-parent route check before gateway admission: CONNECT and SOCKS5 deny before resolution; verify allowed bytes from fixed loopback origin; both use same-account named gateway'
    if(Test-Path -LiteralPath $stage){throw 'Guest staging directory already exists'}
    $null=New-Item -ItemType Directory -Path $stage
    $created=$true
    $null=New-Item -ItemType Directory -Path "$stage\bin"
    foreach($name in 'cageforge-windows-command-runner','cageforge-windows-setup','cageforge-windows-test-fixture'){
        Copy-Item -LiteralPath "$PSScriptRoot\$name.exe" -Destination "$stage\bin"
    }
    Copy-Item -LiteralPath "$PSScriptRoot\launcher.exe" -Destination "$stage\bin\pr56-observe.exe"
    Copy-Item -LiteralPath "$PSScriptRoot\windows_backend.exe" -Destination "$stage\bin"
    $null = New-Item -ItemType Directory -Path $dir
    $ownsDir = $true
    Copy-Item -LiteralPath "$PSScriptRoot\peer-http.exe" -Destination $app
    Copy-Item -LiteralPath "$PSScriptRoot\launcher.exe" -Destination $launcher
    $sid = & $launcher sid
    if ($LASTEXITCODE -ne 0) { throw "derive profile SID: $LASTEXITCODE" }
    
    if ($sid -notmatch '^S-1-15-2-(\d+-){6}\d+$') { throw 'unexpected test profile SID' }
    $acl = Get-Acl -LiteralPath $dir
    $entry = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'ReadAndExecute','ContainerInherit, ObjectInherit','None','Allow')
    $acl.AddAccessRule($entry)
    Set-Acl -LiteralPath $dir -AclObject $acl
    Copy-Item -LiteralPath "$PSScriptRoot\peer-rule.ps1" -Destination "$stage\bin"
    $env:PR56_PEER_RULE=$ruleName
    $env:PR56_PEER_SID=$sid
    $env:PR56_PEER_NONCE=$id
    $si=[Diagnostics.ProcessStartInfo]::new()
    $si.FileName="$stage\bin\windows_backend.exe"
    $si.WorkingDirectory="$stage\bin"
    $si.Arguments='--exact laptop_proxy_policy_and_route_mismatch --test-threads=1 --nocapture'
    $si.UseShellExecute=$false
    $si.RedirectStandardOutput=$true
    $si.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($si)
    try{
        $out=$p.StandardOutput.ReadToEndAsync()
        $err=$p.StandardError.ReadToEndAsync()
        $p.WaitForExit()
        Note $out.Result
        Note $err.Result
        Note "exit=$($p.ExitCode)"
        if($out.Result -notmatch 'running 1 test'){throw 'Expected exactly one native test'}
    }finally{$p.Dispose()}
}catch{Note "harness_error=$($_.Exception.Message)"}
finally{
    if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) { try { Remove-NetFirewallRule -Name $ruleName; Note 'rule_removed=true' } catch { Note "rule_cleanup_error=$($_.Exception.Message)" } }
    if ($ownsDir) { try { Remove-Item -LiteralPath $dir -Recurse -Force } catch { Note "fixture_cleanup_error=$($_.Exception.Message)" } }
    if($created){try{Remove-Item -LiteralPath $stage -Recurse -Force}catch{Note "cleanup_error=$($_.Exception.Message)"}}
    Note 'completed=true'
}
