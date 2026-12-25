# SPDX-License-Identifier: Apache-2.0
$ErrorActionPreference = 'Continue'
function Write-VolumeSpace($stage) {
  foreach ($drive in Get-PSDrive -PSProvider FileSystem) {
    Write-Host ("{0} - {1} has {2:F0} MiB free" -f $stage, $drive.Root, ($drive.Free / 1MB))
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
Write-VolumeSpace 'Before backend tests'
& cargo @arguments 2>&1 | Tee-Object -FilePath $logPath
$exitCode = $LASTEXITCODE
Write-VolumeSpace 'After backend tests'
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
