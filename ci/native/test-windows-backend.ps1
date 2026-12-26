# SPDX-License-Identifier: Apache-2.0
$ErrorActionPreference = 'Continue'
function Write-VolumeSpace($stage) {
  foreach ($drive in Get-PSDrive -PSProvider FileSystem) {
    Write-Host ("{0} - {1} has {2:F0} MiB free" -f $stage, $drive.Root, ($drive.Free / 1MB))
  }
}

function Write-SetupUsage {
  if ($env:FEATURE_MODE -ne 'all-features') { return }
  $os = Get-CimInstance Win32_OperatingSystem
  Write-Host ("Free physical memory {0:F0} MiB" -f ($os.FreePhysicalMemory / 1024))
  foreach ($page in Get-CimInstance Win32_PageFileUsage) {
    Write-Host ("Page file {0} allocated {1} MiB, in use {2} MiB" -f $page.Name, $page.AllocatedBaseSize, $page.CurrentUsage)
  }
  $root = [Environment]::GetFolderPath('UserProfile') | Split-Path -Parent
  $profiles = @(Get-ChildItem -LiteralPath $root -Directory -Force -Attributes !ReparsePoint |
    Where-Object { $_.Name -match '^Cgf(Off|On)_[a-f0-9]{12}(\.|$)' })
  Write-Host ("Sandbox profile directories {0}" -f $profiles.Count)
  $areas = [ordered]@{
    'Default profile' = Join-Path $root 'Default'
    'Sandbox profiles' = $profiles.FullName
    'Runner temp' = $env:TEMP
    'Protected setup' = Join-Path $env:ProgramData 'Cageforge\windows-sandbox'
  }
  foreach ($entry in $areas.GetEnumerator()) {
    $bytes = 0L
    $database = 0L
    # Only totals. Skip junctions and unreadable files on the disposable runner.
    foreach ($path in $entry.Value) {
      Get-ChildItem -LiteralPath $path -Recurse -Force -File -Attributes !ReparsePoint -ErrorAction SilentlyContinue |
        ForEach-Object {
          $bytes += $_.Length
          if ($_.Name -like 'capabilities.db*') { $database += $_.Length }
        }
    }
    Write-Host ("{0} readable files {1:F2} MiB, including ACL databases {2:F2} MiB" -f $entry.Key, ($bytes / 1MB), ($database / 1MB))
  }
}

Write-VolumeSpace 'Before backend build'
if ($env:GITHUB_ACTIONS -eq 'true' -and $env:FEATURE_MODE -eq 'all-features' -and $PWD.Drive.Free -lt 2GB) {
  # The helper pair is already staged outside the release build tree.
  # Cargo puts build scripts and cross-target binaries in separate trees.
  $target = rustc --print host-tuple
  if ($LASTEXITCODE -ne 0 -or !$target) { throw 'Cannot determine the Rust target' }
  foreach ($buildRoot in 'target', "target/$target") {
    cargo clean --locked --release --target-dir $buildRoot
    if ($LASTEXITCODE -ne 0) { exit 1 }
  }
  Write-VolumeSpace 'After releasing build space'
}

$reportDirectory = Join-Path $PWD 'test-reports'
New-Item -ItemType Directory -Force -Path $reportDirectory | Out-Null
$featureArgs = switch ($env:FEATURE_MODE) {
  'no-default-features' { '--no-default-features' }
  'bundled-helpers' { '--features'; 'bundled-helpers' }
  'all-features' { '--all-features' }
  default { throw "Unknown feature mode $env:FEATURE_MODE" }
}
$logPath = Join-Path $reportDirectory "$env:FEATURE_MODE.log"
$arguments = @('test', '--locked', '-p', 'cageforge-windows') + @($featureArgs)
$list = & cargo @arguments --test windows_backend -- --list
if ($LASTEXITCODE -ne 0) { exit 1 }
$names = @($list | Where-Object { $_ -match ': test$' } | ForEach-Object { $_ -replace ': test$', '' })
$psec = @($names | Where-Object { $_.StartsWith('psec::') })
$negative = 'missing_process_security_environment_rejects_network_before_launch'
$server = @($names | Where-Object { $_ -notin $psec -and $_ -ne $negative })
if (!$psec.Count -or !$server.Count -or $names -notcontains $negative) { throw 'Incomplete Windows test inventory' }
if ($env:WINDOWS_SUITE -eq 'psec') {
  $expected = $psec.Count
  $arguments += @('--test', 'windows_backend', '--', 'psec::')
} else {
  $expected = $server.Count
  $arguments += @('--', '--skip', 'psec::', '--skip', $negative)
}
if ($env:WINDOWS_SUITE -eq 'server' -and $env:FEATURE_MODE -eq 'all-features') {
  # Only this lane requires read access to the Windows Security log.
  $cursor = 'process::audit::cursor::tests::stale_security_cursor_resumes_once_without_replaying_events'
  $result = & cargo test --locked -p cageforge-windows --all-features --lib $cursor -- --exact --ignored --color never --format pretty
  $code = $LASTEXITCODE
  $result
  if ($code -ne 0 -or $result -notcontains "test $cursor ... ok") { exit 1 }
}
Write-VolumeSpace 'Before backend tests'
Write-SetupUsage
# Report large changes between test results without changing Cargo's log.
# A result marks a sampling point. Other tests can run at the same time.
$systemVolume = [System.IO.DriveInfo]::new($env:SystemDrive)
$lastFree = $systemVolume.AvailableFreeSpace
& cargo @arguments 2>&1 | Tee-Object -FilePath $logPath | ForEach-Object {
  $_
  if ($env:FEATURE_MODE -eq 'all-features' -and $_ -match '^test .+ \.\.\. (ok|FAILED)$') {
    $free = $systemVolume.AvailableFreeSpace
    if ([Math]::Abs($free - $lastFree) -ge 256MB) {
      Write-Host ("System volume {0:F0} MiB free, change {1:F0} MiB" -f ($free / 1MB), (($free - $lastFree) / 1MB))
      $lastFree = $free
    }
  }
}
$exitCode = $LASTEXITCODE
Write-VolumeSpace 'After backend tests'
Write-SetupUsage
$output = if (Test-Path -LiteralPath $logPath) {
  Get-Content -LiteralPath $logPath -Raw
} else {
  ''
}

$tests = [regex]::Matches(
  $output,
  '(?m)^test (?<name>.+?) \.\.\. (?<status>ok|FAILED|ignored)\r?$'
) | ForEach-Object {
  [ordered]@{
    name = $_.Groups['name'].Value
    status = $_.Groups['status'].Value
  }
}
$summaries = [regex]::Matches(
  $output,
  '(?m)^test result: (?<summary>.+?)\r?$'
) | ForEach-Object {
  $_.Groups['summary'].Value
}
$report = [ordered]@{
  feature_mode = $env:FEATURE_MODE
  exit_code = $exitCode
  log_file = Split-Path -Leaf $logPath
  tests = @($tests)
  summaries = @($summaries)
}
$filtered = $names.Count - $expected
$summary = "test result: ok. $expected passed; 0 failed; 0 ignored; 0 measured; $filtered filtered out;"
ConvertTo-Json -InputObject @($report) -Depth 8 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $reportDirectory 'report.json')
if ($exitCode -ne 0 -or !$output.Contains($summary)) { exit 1 }
