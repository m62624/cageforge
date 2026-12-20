// SPDX-License-Identifier: Apache-2.0

//! Built as a third-party program against packaged crates only.

use cageforge::Cageforge;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = Cageforge::helpers();
    assert!(manager.has_embedded());
    assert!(matches!(manager.status()?, cageforge::HelperStatus::Missing(_)));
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
    #[cfg(windows)]
    setup.uninstall()?;
    let output = result?;
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout)?.trim(), "standalone");
    let set = manager.resolve()?;
    assert_eq!(set.source(), cageforge::HelperSource::Embedded);
    set.verify()?;
    Ok(())
}
