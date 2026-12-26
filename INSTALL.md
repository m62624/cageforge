# Install Cageforge

Choose one installation method. Use the package for your operating system and processor (x86-64 or ARM64).
If you use a library, go to [Native helpers](https://github.com/m62624/cageforge/blob/main/INSTALL.md#native-helpers).

## Install the CLI

On Windows, use the MSI. On macOS or Linux, use Homebrew or the shell
installer. These options work without Rust.

### Homebrew on macOS or Linux

Install the CLI from the [Cageforge tap](https://github.com/m62624/homebrew-cageforge)
and open the manual page for your system.

```sh
brew install m62624/cageforge/cageforge-cli
man 1 cageforge-cli
```

### Windows MSI

Download the `cageforge-cli-` MSI for your processor from the
[latest release](https://github.com/m62624/cageforge/releases/latest).
Open the file and follow the installer. The default directory is
`C:\Program Files\cageforge-cli\bin`. Continue with [Windows setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup).

### Installer scripts

Download the script for your system. Review it before you run the second
command. The scripts install the latest release in `CARGO_HOME/bin`.
The default is `.cargo/bin` in your home directory.

**Linux or macOS**

```sh
curl --proto '=https' --tlsv1.2 -fsSL -o cageforge-cli-installer.sh \
  https://github.com/m62624/cageforge/releases/latest/download/cageforge-cli-installer.sh
sh ./cageforge-cli-installer.sh
```

**Windows PowerShell**

```powershell
Invoke-WebRequest -Uri https://github.com/m62624/cageforge/releases/latest/download/cageforge-cli-installer.ps1 -OutFile .\cageforge-cli-installer.ps1
.\cageforge-cli-installer.ps1
```

If Windows blocks the script, use the MSI.

### Portable archive

Download the `cageforge-cli-` ZIP for Windows or `.tar.xz` for Linux or macOS
from the [latest release](https://github.com/m62624/cageforge/releases/latest).
Extract the entire archive. Add the directory that contains the CLI to `PATH`.

### Prebuilt binary with Cargo

If you have [cargo-binstall](https://crates.io/crates/cargo-binstall), run

```sh
cargo binstall cageforge-cli
```

### From source

Install Rust. To build the [published CLI](https://crates.io/crates/cageforge-cli)
on Linux, macOS or Windows, run

```sh
cargo install --locked cageforge-cli
```

On Linux, the CLI tries a compatible system Bubblewrap first. The default
build also includes a verified copy. You can request it explicitly with
`cargo install --locked cageforge-cli --features linux-bundled-bubblewrap`.
Run `cageforge-cli doctor` to check which copy the CLI selects.

For a Git checkout, check the [build requirements](https://github.com/m62624/cageforge/blob/main/ci/README.md#build-from-a-git-checkout).
From the repository root, prepare the native helpers before installation.

```sh
python3 ci/dist/prepare-native-helpers.py
cargo install --locked --path crates/cageforge-cli
```

### Check the installation

On Windows, keep these three files together after an MSI, ZIP or PowerShell installation.

- `cageforge-cli.exe`
- `cageforge-windows-setup.exe`
- `cageforge-windows-command-runner.exe`

With `cargo binstall` or `cargo install`, expect only `cageforge-cli.exe` on Windows.
It contains both helpers. During setup, the CLI extracts them to your user cache and checks their hashes.
You do not need a separate download.

Open a new terminal and run

```sh
cageforge-cli --version
cageforge-cli doctor
```

Use `cageforge-cli manual` for [offline help](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/README.md#offline-help).

## Windows setup

Run `cageforge-cli doctor` to check the selected backend. MXC runs as the current user in a ProcessContainer.
For ACL or the MXC proxy, run setup once as the user who will run the commands.
See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) before you choose a network or temporary storage mode.

<details>
<summary>Windows — install and check the sandbox in PowerShell</summary>

Check the administrator prompt before you approve it.

```powershell
cageforge-cli setup install
cageforge-cli setup status
```

Look for `setup is ready`. A successful status check can also report missing or stale resources.
Both `setup status` and `doctor` leave the permissions journal and its recovery files unchanged.

</details>

Setup selects MXC when available and ACL otherwise. To choose, use
`cageforge-cli setup install --windows-backend acl`, `mxc` or `both`.
A second install keeps the first backend. See [setup selection](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection).
Only ACL creates two local users. It can start large projects more slowly than MXC.
ACL uses `CgfOff_` for offline and proxy commands. It uses `CgfOn_` for direct access.
MXC uses your account. Its proxy runs in a separate AppContainer. It needs no extra account.
Setup also creates firewall rules and protected copies of the helpers under `%ProgramData%\Cageforge`.
An ordinary launch checks these resources without an administrator prompt.

After an upgrade, run `cageforge-cli doctor`. It checks the user cache and
the protected Windows installation separately. If the installation needs an
update, stop all sandboxed commands and run `cageforge-cli setup install`.
Windows can ask for approval again. Updating the cache alone leaves the
installed copies unchanged.

### Upgrade from 0.15.1 on Windows

Run `cageforge-cli doctor` with the new CLI. If it reports a legacy ACL
installation, stop all sandboxes. Run `cageforge-cli setup install` to
keep ACL and its two accounts. This also installs MXC if available.

For MXC alone, first check that `doctor` selects MXC and that your policies
do not need ACL. For example, glob rules require ACL. Use the new CLI under
the same Windows account for both steps.

1. Run `cageforge-cli setup uninstall` to restore permissions and remove
   the managed accounts and their profiles. Stop if this fails.
2. Run `cageforge-cli setup install --windows-backend mxc` for MXC Proxy.
   MXC Offline and Direct need no setup.

Cageforge updates its records automatically. Use the new CLI for removal.

## Native helpers

A helper is a small program that starts or supervises a sandbox.
The CLI, the default [Rust library](https://crates.io/crates/cageforge), the Python wheel and the JVM package supply the files.
An application that uses a library can run without the CLI.
The Windows ACL backend requires setup through the CLI or the library.

| System | What the helpers do |
| --- | --- |
| Linux | The launcher uses a compatible system Bubblewrap or the verified copy in the package. The kernel must allow user namespaces and `close_range` with `CLOSE_RANGE_CLOEXEC`. |
| macOS | A temporary `launchd` service starts the command under Seatbelt. |
| Windows | MXC starts a ProcessContainer. ACL uses two local accounts and a protected runner. |

The CLI can create its private cache on first use. A missing cache before that step is normal.
To prepare the files offline and check them, run these commands.

```sh
cageforge-cli helpers embedded
cageforge-cli helpers verify
```

The cache is specific to the user, version and processor.
`helpers verify` checks existing files. It never downloads or repairs files.
Only applications that supply their own helpers need the separate `cageforge-helpers-` archive.
Match its version and target to the library.
See [locations, source builds and repair](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).

Continue with the [first CLI example](https://github.com/m62624/cageforge#start-with-the-cli)
or [run a command from Rust](https://docs.rs/cageforge/latest/cageforge/#run-a-command).

## Uninstall

Stop all sandboxed commands. If other applications use Cageforge, check
which backends and helpers they still need.

### 1. Remove Windows setup

On Linux and macOS, go to step 2. On Windows, use the account that ran
setup. Run this command **before** you remove the CLI or the MSI.

```powershell
cageforge-cli setup uninstall
```

This command removes both backends if you installed both. It restores file
permissions and removes the setup files and firewall rules for your account.
For ACL, it also removes the two sandbox accounts, their Windows profiles,
the local group and the trace service.

Your project files, CLI and user cache stay in place.
**If removal fails, stop here.** Keep the CLI and the permissions journal.
Follow the instructions in the error message.

<details>
<summary>Where Windows stores setup files</summary>

Run `cageforge-cli setup status` before removal. If setup is ready, it shows
the exact directory and the installed backends. `OWNER` identifies your Windows
account. Let `setup uninstall` remove these resources.

| Location | Contents |
| --- | --- |
| `%ProgramData%\Cageforge\windows-sandbox\OWNER` | `setup.json`, the permissions journal (`capabilities.db` or older `capabilities.json`), `capabilities.lock`, recovery files and, for ACL, `credentials.json.dpapi`. |
| `%ProgramData%\Cageforge\windows-sandbox\OWNER\bin` | Protected helper programs and `runner-manifest.json`. |
| `%ProgramData%\Cageforge\Cageforge.KernelFile.SID.exe` | ACL trace service program. `SID` is your Windows account ID. |
| `HKLM\SOFTWARE\Cageforge\WindowsSandbox\Owners\OWNER` | Setup records. The registry key can remain after removal. |

The ACL group name starts with `CgfGrp_`. Windows chooses the profile paths
for the `CgfOff_` and `CgfOn_` accounts. To see matching paths before removal,
run this command in PowerShell.

```powershell
Get-CimInstance Win32_UserProfile |
    Where-Object LocalPath -Match '\\Cgf(Off|On)_[0-9a-f]{12}(\.|$)' |
    Select-Object LocalPath
```

Do not delete profiles, registry keys or the shared `%ProgramData%\Cageforge`
directory by hand. Other users can have their own setup.

</details>

### 2. Clear user data if needed

On all systems, choose what to remove before you uninstall the CLI.

| Command | What it does |
| --- | --- |
| `cageforge-cli helpers status` | Shows the exact cache directory. |
| `cageforge-cli helpers remove --yes` | Removes the helpers and `manifest.json` for this version and target. It keeps the directory, `.cageforge.lock` and other versions. |
| `cageforge-cli permissions list` | Shows saved approvals. |
| `cageforge-cli permissions revoke-all --yes` | Revokes all saved approvals in the selected store. It keeps the file. |

For a custom directory, add `--directory PATH` to the helper commands
or `--permission-store PATH` to the approval commands.
Use the same absolute path as before.

<details>
<summary>Where to find caches, saved approvals and old profiles</summary>

Use the `VERSION` and `TARGET` from the directory shown by `helpers status`.
For example, a Linux cache can end in `0.16.0/x86_64-unknown-linux-gnu`.

| System | Helper cache | Saved approvals |
| --- | --- | --- |
| Linux | `~/.local/share/cageforge/helpers/VERSION/TARGET` | `~/.local/state/cageforge/permissions.json` |
| macOS | `~/Library/Application Support/Cageforge/helpers/VERSION/TARGET` | `~/Library/Application Support/cageforge/permissions.json` |
| Windows | `%LOCALAPPDATA%\Cageforge\helpers\VERSION\TARGET` | `%LOCALAPPDATA%\cageforge\permissions.json` |

On Linux, `XDG_DATA_HOME` can replace `~/.local/share` and `XDG_STATE_HOME`
can replace `~/.local/state`.

After all applications stop using the cache, you can delete unused
`VERSION/TARGET` directories. To discard the empty approval store, delete
`permissions.json` and `permissions.json.lock` when no application uses them.
Keep the system copy of Bubblewrap on Linux.

If you used `profile save` in 0.15.1, your TOML copies stay in these directories.
You can delete individual `.toml` files that you no longer need.

| Linux | macOS | Windows |
| --- | --- | --- |
| `~/.config/cageforge/profiles` | `~/Library/Application Support/Cageforge/profiles` | `%LOCALAPPDATA%\Cageforge\profiles` |

On Linux, `XDG_CONFIG_HOME` can replace `~/.config`.
Other TOML files and diagnostic logs stay at the paths you chose with
`--config`, `CAGEFORGE_CONFIG`, `--diagnostic-file` or `--diagnostic-log`.
Delete them only if you no longer need them.

</details>

<details>
<summary>Temporary files that Cageforge cleans up</summary>

Cageforge normally removes private temporary files when the command or
session ends. After an interruption, the next use of private temp can
clean up abandoned runs. Leave active directories in place.

| System | Private temporary data |
| --- | --- |
| Linux and macOS | `TEMP/cageforge-temp-UID/run-ID/data` |
| Windows | `TEMP\Cageforge-Temp\run-ID\data` |

`TEMP` is the [system temporary directory](https://doc.rust-lang.org/std/env/fn.temp_dir.html)
for the process. `UID` is the numeric user ID. Each run has its own `ID`.
Linux can also create `.cageforge-network-*` there or in `/tmp`.
macOS uses `cageforge-macos-launch-*` for the temporary service.
Windows uses `cageforge-windows-setup-*` during setup.

</details>

### 3. Remove the CLI

Find the installed program with `command -v cageforge-cli` on Linux or macOS.
On Windows, run `where.exe cageforge-cli`. Follow the row for your installation.

| Installation | Default program location | Removal |
| --- | --- | --- |
| Windows MSI | `%ProgramFiles%\cageforge-cli\bin` | Remove **cageforge-cli** from **Installed apps**. Windows removes all three programs. |
| Homebrew on Linux | `/home/linuxbrew/.linuxbrew/bin/cageforge-cli` | `brew uninstall cageforge-cli` |
| Homebrew on macOS | `/opt/homebrew/bin/cageforge-cli` on Apple silicon or `/usr/local/bin/cageforge-cli` on Intel | `brew uninstall cageforge-cli` |
| Cargo or cargo-binstall | `~/.cargo/bin/cageforge-cli` on Linux and macOS, `%USERPROFILE%\.cargo\bin\cageforge-cli.exe` on Windows | `cargo uninstall cageforge-cli` |
| Shell installer on Linux or macOS | `~/.cargo/bin/cageforge-cli` | Delete this file. |
| PowerShell installer on Windows | `%USERPROFILE%\.cargo\bin` | Delete the three programs listed below. |
| Portable archive | `cageforge-cli-TARGET/cageforge-cli` on Linux or macOS, the extraction directory on Windows | Delete the program or the three Windows programs. |

The three Windows programs are `cageforge-cli.exe`, `cageforge-windows-setup.exe`
and `cageforge-windows-command-runner.exe`.

<details>
<summary>Custom locations, installer files and PATH</summary>

- [Homebrew](https://brew.sh/) also removes `$(brew --prefix)/share/man/man1/cageforge-cli.1`.
  Run `brew list cageforge-cli` before removal to see all installed files.
- For a custom [Cargo root](https://doc.rust-lang.org/cargo/commands/cargo-uninstall.html),
  run `cargo uninstall --root PATH cageforge-cli`. If you used `--no-track`
  or installed a prebuilt binary with `cargo binstall --install-path`,
  delete the CLI file in the selected directory.
- Cargo and the scripts can use `CARGO_HOME` instead of `~/.cargo`.
  The scripts also accept `CAGEFORGE_CLI_INSTALL_DIR` as the installation root.
- The scripts can leave a receipt at `~/.config/cageforge-cli/cageforge-cli-receipt.json`
  on Linux and macOS or `%LOCALAPPDATA%\cageforge-cli\cageforge-cli-receipt.json` on Windows.
  If you set `XDG_CONFIG_HOME`, look in its `cageforge-cli` directory instead.
  You can delete the receipt after removal.
- Remove a `PATH` entry only if no other tools need it. On Windows, check your
  user `Path`. On Linux and macOS, check `~/.profile`, `~/.bashrc`,
  `~/.bash_profile`, `~/.bash_login`, `~/.zshrc`, `~/.zshenv` and
  `~/.config/fish/conf.d/cageforge-cli.env.fish`. Keep shared files such as
  `~/.cargo/env` and `~/.cargo/env.fish`.
- Delete downloaded installers, archives and manual pages you saved yourself
  only if you no longer need them.

</details>
