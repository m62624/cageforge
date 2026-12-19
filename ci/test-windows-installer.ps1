# SPDX-License-Identifier: Apache-2.0
# Run on a disposable native Windows runner with downloaded release artifacts.
param([Parameter(Mandatory)][string]$Target)

$ErrorActionPreference = 'Stop'
$artifacts = (Resolve-Path artifacts).Path
$work = Join-Path $env:RUNNER_TEMP 'Cageforge installer test'
$stem = "cageforge-cli-$Target"
$names = 'cageforge-cli.exe', 'cageforge-windows-setup.exe', 'cageforge-windows-command-runner.exe'
$msi = "$artifacts\$stem.msi"
$bin = "$env:ProgramFiles\cageforge-cli\bin"
$cli = "$bin\cageforge-cli.exe"

function Assert-InstalledFiles([string]$Directory) {
    foreach ($name in $names) {
        $expected = (Get-FileHash "$work\zip\$name").Hash
        if ((Get-FileHash "$Directory\$name").Hash -ne $expected) {
            throw "Installed file differs from ZIP: $Directory\$name"
        }
        Write-Host "Verified $Directory\$name"
    }
}

function Invoke-Msi([string]$Operation, [string]$Package) {
    $log = "$work\$Operation-$(Split-Path $Package -Leaf).log"
    $arguments = "/$Operation `"$Package`" /qn /norestart /L*v `"$log`""
    $process = Start-Process msiexec.exe -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        Select-String -Path $log -Pattern 'Return value 3' -Context 15,2
        throw "msiexec /$Operation failed for $Package with code $($process.ExitCode)"
    }
}

if ($env:CAGEFORGE_INSTALL_TEST_RUNNER -ne 'github-hosted' -or (Test-Path $bin)) {
    throw 'Installer tests require a clean GitHub-hosted runner'
}
Expand-Archive "$artifacts\$stem.zip" -DestinationPath "$work\zip"
$env:CAGEFORGE_CLI_DOWNLOAD_URL = ([uri]::new($artifacts)).AbsoluteUri.TrimEnd('/')
$env:CAGEFORGE_CLI_INSTALL_DIR = "$work\PowerShell install"
$env:CAGEFORGE_CLI_NO_MODIFY_PATH = '1'
$env:XDG_CONFIG_HOME = "$work\config"
pwsh -NoProfile -NonInteractive -File "$artifacts\cageforge-cli-installer.ps1"
if ($LASTEXITCODE) { throw 'PowerShell installation failed' }
Assert-InstalledFiles "$env:CAGEFORGE_CLI_INSTALL_DIR\bin"

# The last pre-0.14 MSI contains only the CLI. Verify a real major upgrade.
$hashes = @{
    'x86_64-pc-windows-msvc' = '836691a031084124fdca7d097db8ff4f88c6ccfdf2156de3c520fb9557abadc0'
    'aarch64-pc-windows-msvc' = 'e8e621e7a741d2aee7d7d60fa2a986d11f15e3b0d3851af8715e6c86f22b1898'
}
$old = "$work\previous.msi"
Invoke-WebRequest "https://github.com/m62624/cageforge/releases/download/v0.13.0/$stem.msi" -OutFile $old
if ((Get-FileHash $old).Hash -ne $hashes[$Target]) { throw 'Unexpected v0.13.0 MSI' }
Invoke-Msi i $old
if ((& $cli --version) -ne 'cageforge-cli 0.13.0') { throw 'Previous MSI installation failed' }
Invoke-Msi i $msi
try {
    Assert-InstalledFiles $bin
    $products = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object DisplayName -eq 'cageforge-cli')
    if ($products.Count -ne 1 -or $products[0].DisplayVersion -eq '0.13.0') {
        throw 'MSI must replace the previous installation'
    }
    & $cli setup install
    if ($LASTEXITCODE) { throw 'Setup failed' }
    try {
        $output = & $cli run --windows-os-pipes -- "$env:SystemRoot\System32\cmd.exe" /d /c echo installed
        if ($LASTEXITCODE -or "$output".Trim() -ne 'installed') { throw "Sandbox run failed: $output" }
    } finally {
        & $cli setup uninstall
        if ($LASTEXITCODE) { throw 'Setup uninstall failed' }
    }
} finally {
    Invoke-Msi x $msi
}
foreach ($name in $names) {
    if (Test-Path "$bin\$name") { throw "MSI uninstall left $name behind" }
}
