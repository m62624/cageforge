# SPDX-License-Identifier: Apache-2.0
# Shared destructive checks. Invoke through one of the two host-specific entries.
#requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$Target,
    [Parameter(Mandatory)][string]$Artifacts,
    [Parameter(Mandatory)][string]$Work,
    [string]$PreviousMsi
)

$ErrorActionPreference = 'Stop'
$stem = "cageforge-cli-$Target"
$names = 'cageforge-cli.exe', 'cageforge-windows-setup.exe', 'cageforge-windows-command-runner.exe'
$msi = "$artifacts\$stem.msi"
$bin = "$env:ProgramFiles\cageforge-cli\bin"
$cli = "$bin\cageforge-cli.exe"
$userBin = "$env:LOCALAPPDATA\Programs\Cageforge\bin"
$userCli = "$userBin\cageforge-cli.exe"

function Assert-InstalledFiles([string]$Directory) {
    foreach ($name in $names) {
        $expected = (Get-FileHash "$work\zip\$name").Hash
        if ((Get-FileHash "$Directory\$name").Hash -ne $expected) {
            throw "Installed file differs from ZIP: $Directory\$name"
        }
        $info = (Get-Item -LiteralPath "$Directory\$name").VersionInfo
        $numeric = "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart)"
        if ($info.OriginalFilename -ne $name -or $info.FileVersion -ne $version -or $numeric -ne $version) {
            throw "Incorrect Windows version resource in $Directory\$name"
        }
        Write-Host "Verified $Directory\$name"
    }
}

function Invoke-Msi([string]$Operation, [string]$Package, [string]$Occupied = '') {
    $log = "$work\$Operation-$(Split-Path $Package -Leaf)-$([guid]::NewGuid()).log"
    $arguments = "/$Operation `"$Package`" /qn /norestart /L*v `"$log`""
    if ($Occupied) { $arguments += " APPLICATIONFOLDER=`"$Occupied`"" }
    $process = Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($Occupied) {
        if (!$process.ExitCode -or !(Select-String -LiteralPath $log -SimpleMatch 'CageforgeConflict' -Quiet)) {
            throw "MSI did not reject an occupied destination. See $log"
        }
        return
    }
    if ($process.ExitCode -ne 0) {
        Select-String -Path $log -Pattern 'Return value 3' -Context 15,2
        throw "msiexec /$Operation failed for $Package with code $($process.ExitCode)"
    }
    if ($Operation -eq 'i' -and $Package -eq $msi -and
        !(Select-String -LiteralPath $log -SimpleMatch $userCli -Quiet)) {
        throw "Silent MSI missed the existing PowerShell installation. See $log"
    }
}

# Use the same account as the runner, with Windows' newly constructed PATH.
# Child processes of the current terminal would inherit a stale value.
function Assert-FreshCommand([string]$Expected, [string]$ExpectedVersion) {
    $check = {
        $ErrorActionPreference = 'Stop'
        # -CommandType Application returns every match in PATH order.
        $active = (Get-Command cageforge-cli -CommandType Application | Select-Object -First 1).Source
        if ($active -ne $env:EXPECTED_CLI) { throw "Unexpected command: $active" }
        if ((cageforge-cli --version) -ne "cageforge-cli $env:EXPECTED_VERSION" -or $LASTEXITCODE) {
            throw "Unexpected version from $active"
        }
        Write-Host "New terminal selected $active"
    }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($check.ToString()))
    $start = [Diagnostics.ProcessStartInfo]::new("$PSHOME\pwsh.exe", "-NoProfile -NonInteractive -EncodedCommand $encoded")
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $work
    $start.Environment['Path'] = [UserEnvironment]::FreshPath()
    $start.Environment['EXPECTED_CLI'] = $Expected
    $start.Environment['EXPECTED_VERSION'] = $ExpectedVersion
    $child = [Diagnostics.Process]::Start($start)
    try {
        if (!$child.WaitForExit(30000)) {
            $child.Kill($true)
            throw 'Fresh command lookup timed out'
        }
        if ($child.ExitCode) { throw "Fresh command lookup failed for $Expected" }
    } finally { $child.Dispose() }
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

# The entry script supplies its own host guard. Fail closed if invoked directly.
if (!(Get-Command Assert-InstallerTestHost -CommandType Function -ErrorAction SilentlyContinue)) {
    throw 'Use the GitHub-hosted or Windows Sandbox installer test entry'
}
Assert-InstallerTestHost
if ((Test-Path $bin) -or (Test-Path $userBin) -or (Test-Path $work) -or
    (Get-Command cageforge-cli -ErrorAction SilentlyContinue)) {
    throw 'Installer tests require an empty destination and no CLI on PATH'
}
Write-Host "Testing $Target in $work"
foreach ($name in "$stem.msi", "$stem.zip") {
    $hash = (Get-FileHash -LiteralPath "$artifacts\$name" -Algorithm SHA256).Hash
    if ((Get-Content -LiteralPath "$artifacts\$name.sha256" -Raw).TrimEnd() -ne "$hash *$name") {
        throw "Wrong release digest for $name"
    }
}
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class UserEnvironment {
    [DllImport("userenv.dll", SetLastError = true)]
    static extern bool CreateEnvironmentBlock(out IntPtr block, IntPtr token, bool inherit);
    [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr block);
    public static string FreshPath() {
        IntPtr start;
        using (var current = WindowsIdentity.GetCurrent()) {
            if (!CreateEnvironmentBlock(out start, current.Token, false))
                throw new System.ComponentModel.Win32Exception();
        }
        try {
            IntPtr entry = start;
            while (true) {
                string s = Marshal.PtrToStringUni(entry);
                if (s.Length == 0) throw new Exception("No PATH in the new environment");
                if (s.StartsWith("Path=", StringComparison.OrdinalIgnoreCase)) return s.Substring(5);
                entry = IntPtr.Add(entry, (s.Length + 1) * 2);
            }
        } finally { DestroyEnvironmentBlock(start); }
    }
}
'@
Expand-Archive "$artifacts\$stem.zip" -DestinationPath "$work\zip"
$version = (& "$work\zip\cageforge-cli.exe" --version) -replace '^cageforge-cli ', ''
if ($LASTEXITCODE -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Unexpected ZIP version' }
$originalPath = [UserEnvironment]::FreshPath()
$env:CAGEFORGE_CLI_DOWNLOAD_URL = ([uri]::new($artifacts)).AbsoluteUri.TrimEnd('/')
$custom = "$work\PowerShell install"
$env:CAGEFORGE_CLI_INSTALL_DIR = $custom
$env:CAGEFORGE_CLI_NO_MODIFY_PATH = '1'
$env:XDG_CONFIG_HOME = "$work\config"
& {
    # Try a changed copy without touching the ZIP used for the remaining tests.
    $bad = New-Item -ItemType Directory -Path "$work\changed"
    Copy-Item -LiteralPath "$artifacts\$stem.zip" -Destination $bad.FullName
    [IO.File]::AppendAllText("$bad\$stem.zip", 'changed')
    $good = $env:CAGEFORGE_CLI_DOWNLOAD_URL
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $env:CAGEFORGE_CLI_DOWNLOAD_URL = ([uri]::new($bad.FullName)).AbsoluteUri
        $failure = (& "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -File "$artifacts\cageforge-cli-installer.ps1" 2>&1 | Out-String)
        if (!$LASTEXITCODE -or $failure -notmatch 'SHA-256 mismatch' -or (Test-Path $custom)) {
            throw "Expected the generated installer to reject a modified ZIP before installation: $failure"
        }
    } finally { $env:CAGEFORGE_CLI_DOWNLOAD_URL = $good }
}
& "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -File "$artifacts\cageforge-cli-installer.ps1"
if ($LASTEXITCODE) { throw 'PowerShell installation failed' }
Assert-InstalledFiles "$custom\bin"
if ([UserEnvironment]::FreshPath() -ne $originalPath) { throw 'NO_MODIFY_PATH changed PATH' }

# Keep the custom copy outside the next installation's search roots.
Remove-Item Env:CAGEFORGE_CLI_INSTALL_DIR, Env:CAGEFORGE_CLI_NO_MODIFY_PATH
$env:XDG_CONFIG_HOME = "$work\default-config"
& "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -File "$artifacts\cageforge-cli-installer.ps1"
if ($LASTEXITCODE) { throw 'Default PowerShell installation failed' }
Assert-InstalledFiles $userBin
Assert-FreshCommand $userCli $version

# A custom target must not let an unrelated helper disappear, even under /qn.
$occupied = "$work\Unrelated installation"
New-Item -ItemType Directory -Path "$occupied\bin" | Out-Null
$sentinel = "$occupied\bin\$($names[1])"
Set-Content -LiteralPath $sentinel -Value 'preserve' -NoNewline
Invoke-Msi i $msi $occupied
if ((Get-Content -LiteralPath $sentinel -Raw) -ne 'preserve' -or (Test-Path "$occupied\bin\$($names[0])")) {
    throw 'MSI changed an unowned directory'
}
Assert-FreshCommand $userCli $version

# The last pre-0.14 MSI contains only the CLI. Verify a real major upgrade.
$hashes = @{
    'x86_64-pc-windows-msvc' = '836691a031084124fdca7d097db8ff4f88c6ccfdf2156de3c520fb9557abadc0'
    'aarch64-pc-windows-msvc' = 'e8e621e7a741d2aee7d7d60fa2a986d11f15e3b0d3851af8715e6c86f22b1898'
}
$old = "$work\previous.msi"
if ($PreviousMsi) {
    Copy-Item -LiteralPath $PreviousMsi -Destination $old
} else {
    Invoke-WebRequest "https://github.com/m62624/cageforge/releases/download/v0.13.0/$stem.msi" -OutFile $old
}
if ((Get-FileHash $old).Hash -ne $hashes[$Target]) { throw 'Unexpected v0.13.0 MSI' }
Invoke-Msi i $old
if ((& $cli --version) -ne 'cageforge-cli 0.13.0') { throw 'Previous MSI installation failed' }
Assert-FreshCommand $cli '0.13.0'
Invoke-Msi i $msi
try {
    Assert-InstalledFiles $bin
    Assert-FreshCommand $cli $version
    # All installed executables match the ZIP. Inspect the MSI copy once.
    $page = (& $cli manual --format man | Out-String).Replace('\-', '-')
    if ($LASTEXITCODE -or !$page.Contains('.TH CAGEFORGE-CLI 1 ') -or
        $page.Contains('PRIVATE DISPLAYS') -or $page.Contains('--gui')) {
        throw 'Expected the Windows manual without Linux display options'
    }
    foreach ($command in 'run', 'check', 'explain') {
        $helpText = (& $cli $command --help | Out-String)
        if ($LASTEXITCODE -or !$helpText.Contains('Usage:') -or $helpText.Contains('--gui')) {
            throw "Unexpected Windows help for $command"
        }
    }
    $cache = "$work\verified"
    foreach ($directory in @("$work\zip", "$custom\bin", $userBin, $bin)) {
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
    if ($products.Count -ne 1 -or $products[0].DisplayVersion -ne $version) {
        throw 'MSI must replace the previous installation'
    }
    Invoke-InstalledCli @('setup', 'install', '--helpers-dir', $cache) | Out-Null
    Invoke-InstalledCli @('setup', 'install') | Out-Null
    try {
        $before = Invoke-InstalledCli @('setup', 'status')
        if ($before -notmatch 'setup is ready') { throw "Setup did not complete: $before" }
        $doctor = (& $cli doctor 2>&1 | Out-String)
        if ($LASTEXITCODE -or $doctor -notmatch 'Multiple Cageforge CLI installations found' -or
            !$doctor.Contains($userCli) -or !$doctor.Contains($cli)) {
            throw "Expected both installations in doctor: $doctor"
        }
        $junction = "$work\Linked directory"
        New-Item -ItemType Junction -Path $junction -Target $custom | Out-Null
        $saved = $env:Path
        try {
            $env:Path = "$junction\bin;$saved"
            $report = (& $cli doctor 2>&1 | Out-String)
            if ($LASTEXITCODE -or !$report.Contains("$junction\bin") -or
                $report.Contains("$junction\bin\cageforge-cli.exe")) {
                throw "Expected doctor to skip the junction before reading its contents: $report"
            }
        } finally { $env:Path = $saved }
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
Assert-InstalledFiles $userBin
Assert-FreshCommand $userCli $version
if (([UserEnvironment]::FreshPath() -split ';').TrimEnd('\') -contains $bin) {
    throw 'MSI uninstall left its PATH entry behind'
}
