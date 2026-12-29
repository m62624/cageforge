// SPDX-License-Identifier: Apache-2.0

//! Change permissions for future commands. The live reader keeps its access.
//! The new reader must fail after the denial. On Windows, prepare ACL first.
//! The initial command needs a writable folder.

mod support;

use cageforge::{Access, GrantAuthority, PermissionScope, StdioMode};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let project = support::Project::new()?;
    let builder = project.builder;
    #[cfg(windows)]
    let builder = builder.windows_backend(cageforge::WindowsBackendMode::Acl);
    let session = support::build(builder, &project.tool)?.start()?;
    let host = GrantAuthority::new();
    let change = |access| -> Result<(), cageforge::RunError> {
        let request = session.request().path(&project.data, access).build()?;
        // The host approves this exact folder and access level.
        request.check()?;
        session.apply(host.approve(&request, PermissionScope::Session)?)
    };
    let command = |mode: &str| {
        session
            .command(&project.tool)
            .arg(mode)
            .arg(project.data.join("result.txt"))
    };
    // A command builder takes the current permissions when you run it.
    // A plan saved before the change would be stale.
    let writer = command("open-write");
    change(Access::ReadWrite)?;
    assert!(writer.output()?.status.success());
    println!("ReadWrite: report writable");
    let mut reader = command("wait")
        .stdin(StdioMode::Pipe)
        .stdout(StdioMode::Pipe)
        .spawn()?;
    let mut ready = [0];
    reader
        .stdout()
        .ok_or("missing output")?
        .read_exact(&mut ready)?;
    assert_eq!(ready, *b"R");
    assert!(reader.wait_timeout(std::time::Duration::ZERO)?.is_none());

    change(Access::Read)?;
    assert_eq!(command("read").output()?.stdout, b"passed");
    assert_eq!(command("open-write").output()?.status.code(), Some(7));
    println!("Read: report readable, write denied");
    change(Access::Deny)?;
    assert_eq!(command("read").output()?.status.code(), Some(7));
    println!("Deny: new reader blocked");

    // The first reader is still active. It keeps its original rights even
    // though it opens the file after apply. A new reader cannot open it.
    reader.stdin().ok_or("missing input")?.write_all(b"x")?;
    let mut result = [0; 6];
    reader
        .stdout()
        .ok_or("missing output")?
        .read_exact(&mut result)?;
    assert_eq!(result, *b"passed");
    assert!(reader.wait()?.success());
    println!("Original reader: report readable");
    session.shutdown()?;
    Ok(())
}
