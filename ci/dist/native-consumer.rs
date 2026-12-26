// SPDX-License-Identifier: Apache-2.0

//! Built as a third-party program against packaged crates only.

use cageforge::Cageforge;

fn run_readme() -> Result<(), cageforge::RunError> {
    include!("readme.rs")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = Cageforge::helpers();
    assert!(manager.has_embedded());
    assert!(matches!(
        manager.status()?,
        cageforge::HelperStatus::Missing(_)
    ));
    #[cfg(windows)]
    let setup = cageforge::WindowsSetup::new(cageforge::WindowsSetupConfig::new());
    #[cfg(windows)]
    setup.install()?;
    #[cfg(windows)]
    let result = Cageforge::command(r"C:\Windows\System32\cmd.exe")
        .windows_os_pipes()
        .args(["/d", "/c", "echo", "standalone"])
        .output();
    #[cfg(unix)]
    let result = Cageforge::command("/bin/echo").arg("standalone").output();
    let examples = run_readme();
    #[cfg(windows)]
    setup.uninstall()?;
    examples?;
    let output = result?;
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout)?.trim(), "standalone");
    let set = manager.resolve()?;
    assert_eq!(set.source(), cageforge::HelperSource::Embedded);
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    #[cfg(target_os = "linux")]
    let root = home.join("cageforge/helpers");
    #[cfg(target_os = "macos")]
    let root = home.join("Library/Application Support/Cageforge/helpers");
    #[cfg(windows)]
    let root = home.join("Cageforge").join("helpers");
    assert_eq!(set.directory(), root.join(set.version()).join(set.target()));
    set.verify()?;
    Ok(())
}
