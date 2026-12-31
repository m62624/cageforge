# SPDX-License-Identifier: Apache-2.0
$checksums = @{
@PINS@
}

function New-PrivateStage {
    # Give the initiating user, administrators and Windows Installer access.
    # Never stage an elevated installation under an inherited TEMP override.
    $local = [Environment]::GetFolderPath('LocalApplicationData')
    if ($local -notmatch '^[A-Za-z]:\\') { throw 'Local application data must be on a local drive.' }
    $dir = [IO.DirectoryInfo]::new([IO.Path]::Combine($local, "Cageforge-" + [guid]::NewGuid()))
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$sid)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [IO.FileSystemAclExtensions]::Create($dir, $acl)
    } else {
        $dir.Create($acl)
    }
    return $dir
}

function Open-VerifiedFile($stage, $name) {
    if (!$checksums.ContainsKey($name)) { throw "No release digest for $name." }
    $file = [IO.Path]::Combine($stage.FullName, $name)
    $client = [Net.WebClient]::new()
    try {
        $proxy = WebProxyFromEnvironment
        if ($null -ne $proxy) { $client.Proxy = $proxy }
        $uri = [Uri]::new("$($ArtifactDownloadUrls[0])/$name")
        if ($uri.Scheme -notin @('https', 'file')) { throw 'Use an HTTPS or local file source.' }
        if ($auth_token -and $uri.Scheme -eq 'https' -and $uri.Host -eq 'github.com') {
            $client.Headers['Authorization'] = "Bearer $auth_token"
        }
        $inputStream = $client.OpenRead($uri)
        try {
            $output = [IO.File]::Open($file, 'CreateNew', 'Write', 'None')
            try { $inputStream.CopyTo($output) } finally { $output.Dispose() }
        } finally { $inputStream.Dispose() }
    } catch {
        throw "Could not download $name. Check the release URL and network connection."
    } finally { $client.Dispose() }

    # Windows denies replacement and write access until the caller is done.
    $stream = [IO.File]::Open($file, 'Open', 'Read', 'Read')
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
        finally { $sha.Dispose() }
        if ($hash -ne $checksums[$name]) { throw "SHA-256 mismatch for $name. Download the release again." }
        $stream.Position = 0
        return $stream
    } catch {
        $stream.Dispose()
        throw
    }
}

function Invoke-MsiUpdate($stage, $target) {
    # The service reopens the package by name. Keep all parent directories
    # open without delete sharing across the UAC prompt and installation.
    if (-not ('Cageforge.InstallPath' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace Cageforge {
    public static class InstallPath {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);
    }
}
'@
    }
    $locks = [Collections.Generic.List[IDisposable]]::new()
    try {
        $parents = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
        for ($p = $stage; $null -ne $p.Parent; $p = $p.Parent) { $parents.Push($p) }
        foreach ($dir in $parents) {
            $lock = [Cageforge.InstallPath]::CreateFile($dir.FullName, 128, 3, [IntPtr]::Zero, 3, 0x02200000, [IntPtr]::Zero)
            $locks.Add($lock)
            $dir.Refresh()
            if ($lock.IsInvalid -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Cannot safely stage the MSI under $($dir.FullName)."
            }
        }
        $msi = Open-VerifiedFile $stage "cageforge-cli-$target.msi"
        $locks.Add($msi)
        $log = [IO.Path]::Combine($stage.FullName, 'msi.log')
        $process = [Diagnostics.ProcessStartInfo]::new()
        $process.FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'msiexec.exe')
        $process.UseShellExecute = $false
        $process.Arguments = '/i "' + $msi.Name + '" /norestart /L*v "' + $log + '"'
        $installer = [Diagnostics.Process]::Start($process)
        try {
            $installer.WaitForExit()
            $code = $installer.ExitCode
        } finally { $installer.Dispose() }
        if ($code -notin @(0, 1641, 3010)) {
            $reason = switch ($code) {
                1223 { 'Elevation cancelled.' }
                1602 { 'Installation cancelled.' }
                1618 { 'Another installation is running. Wait for it to finish.' }
                1638 { 'Another version is already installed. Check Settings > Apps > Installed apps.' }
                default { 'Check the installed version in Settings > Apps > Installed apps.' }
            }
            if ($code -eq 1603 -and [IO.File]::Exists($log) -and
                (Select-String -Quiet -LiteralPath $log -Pattern 'WIX_DOWNGRADE_DETECTED = \{')) {
                $reason = 'A newer version is installed. Windows Installer blocked the downgrade.'
            }
            if ([IO.File]::Exists($log)) { $reason += " Log: $log" }
            throw "Windows Installer returned $code. $reason"
        }
        if ($code -ne 0) { Write-Warning "Windows Installer returned $code. Restart Windows to finish the update." }
    } finally {
        foreach ($lock in $locks) { $lock.Dispose() }
    }
}

function Install-VerifiedArchive($info) {
    $stage = New-PrivateStage
    $saved = @{}
    $success = $false
    try {
        $archive = Open-VerifiedFile $stage $info.artifact_name
        try {
            Add-Type -AssemblyName System.IO.Compression
            $zip = [IO.Compression.ZipArchive]::new($archive, [IO.Compression.ZipArchiveMode]::Read)
            try {
                foreach ($name in $info.bins) {
                    $entry = $zip.GetEntry($name).Open()
                    try {
                        $exe = [IO.File]::Open([IO.Path]::Combine($stage.FullName, $name), 'CreateNew', 'Write', 'None')
                        try { $entry.CopyTo($exe) } finally { $exe.Dispose() }
                    } finally { $entry.Dispose() }
                }
            } finally { $zip.Dispose() }
        } finally { $archive.Dispose() }

        $options = @{CAGEFORGE_CLI_RECEIPT_TEMPLATE = $receipt}
        if (!$env:CAGEFORGE_CLI_INSTALL_DIR -and $env:CARGO_DIST_FORCE_INSTALL_DIR) {
            $options.CAGEFORGE_CLI_INSTALL_DIR = $env:CARGO_DIST_FORCE_INSTALL_DIR
        }
        if ($env:CAGEFORGE_CLI_UNMANAGED_INSTALL -or $env:CAGEFORGE_CLI_DISABLE_UPDATE) {
            $options.CAGEFORGE_CLI_DISABLE_UPDATE = '1'
        }
        if ($NoModifyPath -or $env:CAGEFORGE_CLI_UNMANAGED_INSTALL -or
            $env:CAGEFORGE_CLI_NO_MODIFY_PATH -or $env:INSTALLER_NO_MODIFY_PATH) {
            $options.CAGEFORGE_CLI_NO_MODIFY_PATH = '1'
        }
        if (![Environment]::UserInteractive -or [Console]::IsInputRedirected -or
            ([Environment]::GetCommandLineArgs() -match '^-NonI(nteractive)?$')) {
            $options.CAGEFORGE_CLI_NONINTERACTIVE = '1'
        }
        foreach ($key in $options.Keys) {
            $saved[$key] = [Environment]::GetEnvironmentVariable($key)
            [Environment]::SetEnvironmentVariable($key, $options[$key])
        }
        $target = $info.artifact_name -replace '^cageforge-cli-', '' -replace '\.zip$', ''
        $cli = [IO.Path]::Combine($stage.FullName, 'cageforge-cli.exe')
        & $cli __install $app_version $target
        if ($LASTEXITCODE -eq 42) {
            # Show the state on disk even if MSI failed. A failed installation
            # stays a failure, regardless of what is now on disk.
            try { Invoke-MsiUpdate $stage $target }
            finally { & $cli __verify-msi $app_version $target }
            if ($LASTEXITCODE -ne 0) {
                throw "Could not confirm the MSI update. Log: $($stage.FullName)\msi.log"
            }
        } elseif ($LASTEXITCODE -ne 0) {
            throw "Cageforge CLI installation stopped (code $LASTEXITCODE)."
        }
        $success = $true
    } finally {
        foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
        # Keep a failed MSI log without retaining any downloaded executables.
        foreach ($file in $stage.GetFiles()) {
            if ($success -or $file.Name -ne 'msi.log') { $file.Delete() }
        }
        if ($stage.GetFiles().Length -eq 0) { $stage.Delete() }
    }
}

$ErrorActionPreference = 'Stop'
$InformationPreference = 'Continue'
$PSNativeCommandUseErrorActionPreference = $false
Install-Binary
