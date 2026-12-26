// SPDX-License-Identifier: Apache-2.0

//! Exercise the public facade against real native filesystem objects.

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn checks_mode_and_keeps_checking_the_open_object_after_rename() {
        let root = tempdir().unwrap();
        let path = root.path().join("control");
        fs::create_dir(&path).unwrap();
        let opened = fs::File::open(&path).unwrap();
        fs::rename(&path, root.path().join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        for (mode, write_ok, private_ok) in [
            (0o700, true, true),
            (0o750, true, false),
            (0o705, true, false),
            (0o720, false, false),
            (0o702, false, false),
        ] {
            opened
                .set_permissions(fs::Permissions::from_mode(mode))
                .unwrap();
            for (policy, ok) in [(ExclusiveWrite, write_ok), (ExclusiveAccess, private_ok)] {
                let result = verify_owner_directory(&opened, policy);
                if ok {
                    result.unwrap();
                } else {
                    assert!(matches!(result, Err(OwnerDirectoryError::ExcessAccess)));
                }
            }
        }
    }
}

use cageforge::{OwnerDirectoryError, OwnerDirectoryPolicy, verify_owner_directory};
use std::fs;
use tempfile::tempdir;

use OwnerDirectoryPolicy::{ExclusiveAccess, ExclusiveWrite};

#[test]
fn rejects_a_regular_file() {
    let file = tempfile::tempfile().unwrap();
    assert!(matches!(
        verify_owner_directory(&file, ExclusiveAccess),
        Err(OwnerDirectoryError::NotDirectory)
    ));
}

#[test]
fn opener_rejects_ambiguous_paths_before_lookup() {
    use cageforge::open_owner_directory;
    let root = tempdir().unwrap();
    assert!(matches!(
        open_owner_directory(std::path::Path::new("relative"), ExclusiveWrite),
        Err(OwnerDirectoryError::RelativePath)
    ));
    assert!(matches!(
        open_owner_directory(&root.path().join("unused").join(".."), ExclusiveAccess),
        Err(OwnerDirectoryError::ParentTraversal)
    ));
}

#[cfg(unix)]
#[test]
fn opener_refuses_final_symlinks_and_returns_the_verified_object() {
    use cageforge::open_owner_directory;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let root = tempdir().unwrap();
    let target = root.path().join("private");
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let held = open_owner_directory(&target, ExclusiveAccess).unwrap();
    assert_eq!(
        held.metadata().unwrap().ino(),
        fs::metadata(&target).unwrap().ino()
    );
    let link = root.path().join("link");
    symlink(&target, &link).unwrap();
    for path in [link.clone(), link.join(""), link.join(".")] {
        assert!(open_owner_directory(&path, ExclusiveAccess).is_err());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_reads_extended_grants_even_with_private_mode_bits() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let root = tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let file = fs::File::open(root.path()).unwrap();
    let chmod = |action: &str, ace: &str| {
        assert!(
            Command::new("/bin/chmod")
                .args([action, ace])
                .arg(root.path())
                .status()
                .unwrap()
                .success()
        );
    };
    chmod("+a", "everyone allow list");
    verify_owner_directory(&file, ExclusiveWrite).unwrap();
    assert!(matches!(
        verify_owner_directory(&file, ExclusiveAccess),
        Err(OwnerDirectoryError::ExcessAccess)
    ));
    chmod("-a", "everyone allow list");
    chmod("+a", "everyone allow add_file");
    assert!(matches!(
        verify_owner_directory(&file, ExclusiveWrite),
        Err(OwnerDirectoryError::ExcessAccess)
    ));
}

#[cfg(windows)]
#[test]
fn windows_checks_the_owner_sid_and_each_effective_directory_grant() {
    use cageforge::open_owner_directory;
    use std::process::Command;
    let root = tempdir().unwrap();
    let path = root.path().join("directory with spaces");
    fs::create_dir(&path).unwrap();
    // Set explicit SIDs so this fixture is independent of runner language and inherited ACLs.
    let set_acl = |rights: &str| {
        let script = r#"
$ErrorActionPreference = 'Stop'
$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($owner)
$acl.SetAccessRuleProtection($true,$false)
$rule = [System.Security.AccessControl.FileSystemAccessRule]
$acl.AddAccessRule($rule::new($owner,'FullControl','Allow'))
if ($env:CF_TEST_RIGHTS) {
    $world = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $acl.AddAccessRule($rule::new($world,$env:CF_TEST_RIGHTS,'Allow'))
}
Set-Acl -LiteralPath $env:CF_TEST_DIRECTORY -AclObject $acl
"#;
        let result = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("CF_TEST_DIRECTORY", &path)
            .env("CF_TEST_RIGHTS", rights)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    set_acl("");
    let file = open_owner_directory(&path, ExclusiveAccess).unwrap();
    set_acl("ReadAndExecute");
    verify_owner_directory(&file, ExclusiveWrite).unwrap();
    assert!(matches!(
        verify_owner_directory(&file, ExclusiveAccess),
        Err(OwnerDirectoryError::ExcessAccess)
    ));
    set_acl("Write");
    assert!(matches!(
        verify_owner_directory(&file, ExclusiveWrite),
        Err(OwnerDirectoryError::ExcessAccess)
    ));
}

#[cfg(windows)]
#[test]
fn facade_creates_and_verifies_owner_only_objects_without_replacing_files() {
    use cageforge::{
        create_owner_directory, create_owner_file, open_owner_directory, verify_owner_file,
    };

    let root = tempdir().unwrap();
    let directory = root.path().join("private");
    create_owner_directory(&directory).unwrap();
    let _opened = open_owner_directory(&directory, ExclusiveAccess).unwrap();
    let path = directory.join("state");
    let file = create_owner_file(&path).unwrap();
    verify_owner_file(&file, ExclusiveAccess).unwrap();
    assert_eq!(
        create_owner_file(&path).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
}
