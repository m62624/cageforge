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

function Invoke-InstalledCli([string[]]$Arguments) {
    Write-Host "Running cageforge-cli $Arguments"
    $start = [System.Diagnostics.ProcessStartInfo]::new($cli)
    $start.WorkingDirectory = $work
    $start.UseShellExecute = $false
    # Give the non-interactive child a finite input stream on hosted runners.
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $process.StandardInput.Close()
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(60000)) {
            Get-Process -Name cageforge* -ErrorAction SilentlyContinue | Format-Table Id, ProcessName, CPU | Out-Host
            $process.Kill($true)
            throw "Timed out running cageforge-cli $Arguments"
        }
        if (-not [System.Threading.Tasks.Task]::WaitAll(@($output, $errors), 5000)) {
            throw "Unclosed output streams after cageforge-cli $Arguments"
        }
        if ($process.ExitCode) { throw "cageforge-cli $Arguments failed: $($errors.Result)" }
        Write-Host $output.Result
        return $output.Result.Trim()
    } finally {
        $process.Dispose()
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
    $cache = "$work\verified"
    foreach ($directory in @("$work\zip", "$env:CAGEFORGE_CLI_INSTALL_DIR\bin", $bin)) {
        $status = & "$directory\cageforge-cli.exe" --diagnostic-format=json helpers status --directory $cache |
            ConvertFrom-Json
        if ($LASTEXITCODE -or $status.installed -ne $false -or (Test-Path $cache)) {
            throw "Expected read-only inspection of a missing cache from $directory"
        }
    }
    Invoke-InstalledCli @('helpers', 'embedded', '--directory', $cache) | Out-Null
    Invoke-InstalledCli @('helpers', 'verify', '--directory', $cache) | Out-Null
    foreach ($name in $names[1..2]) {
        if ((Get-FileHash "$cache\$name").Hash -ne (Get-FileHash "$bin\$name").Hash) {
            throw "Embedded helper differs from MSI: $name"
        }
    }
    $products = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object DisplayName -eq 'cageforge-cli')
    if ($products.Count -ne 1 -or $products[0].DisplayVersion -eq '0.13.0') {
        throw 'MSI must replace the previous installation'
    }
    Invoke-InstalledCli @('setup', 'install', '--helpers-dir', $cache) | Out-Null
    Invoke-InstalledCli @('setup', 'install') | Out-Null
    try {
        $before = Invoke-InstalledCli @('setup', 'status')
        if ($before -notmatch 'setup is ready') { throw "Setup did not complete: $before" }
        Set-Content -Path "$cache\unrelated" -Value preserve -NoNewline
        Invoke-InstalledCli @('helpers', 'remove', '--directory', $cache, '--yes') | Out-Null
        if ((Get-Content "$cache\unrelated" -Raw) -ne 'preserve' -or (Test-Path "$cache\manifest.json")) {
            throw 'Scoped cache removal failed'
        }
        Invoke-InstalledCli @('helpers', 'remove', '--yes') | Out-Null
        $after = Invoke-InstalledCli @('setup', 'status')
        if ($after -notmatch 'setup is ready') { throw "Cache removal affected protected setup: $after" }
        $output = Invoke-InstalledCli @('run', '--windows-os-pipes', '--',
            "$env:SystemRoot\System32\cmd.exe", '/d', '/c', 'echo', 'installed')
        if ($output -ne 'installed') { throw "Unexpected sandbox output: $output" }
    } finally {
        Invoke-InstalledCli @('helpers', 'remove', '--yes') | Out-Null
        Invoke-InstalledCli @('setup', 'uninstall') | Out-Null
    }
} finally {
    Invoke-Msi x $msi
}
foreach ($name in $names) {
    if (Test-Path "$bin\$name") { throw "MSI uninstall left $name behind" }
}
