// SPDX-License-Identifier: Apache-2.0

//! Exercise the installed Seatbelt profile through the public launch path.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec, StdioSpec};
use cageforge_policy::{
    Access, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathSelector, SandboxPolicy,
};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
use tempfile::TempDir;

use super::{backend, context_for_command, policy_for_command, request_for, shell_command};

const PROBE: &str = "CAGEFORGE_DESCRIPTOR_TEST";
const MAKE_COMPRESSED: i32 = 80;

#[test]
fn nested_grants_keep_denials_and_carve_outs_from_either_layer() {
    let backend = backend();
    let env = EnvironmentSpec::inherit_core();
    for reverse in [false, true] {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let work = root.join("work");
        let parent = root.join("project");
        let child = parent.join("child");
        fs::create_dir(&work).unwrap();
        for name in ["blocked", "readonly/output", ".git"] {
            fs::create_dir_all(child.join(name)).unwrap();
        }
        fs::write(parent.join("sibling"), b"saved").unwrap();
        for name in [
            "locked",
            "blocked/file",
            "hidden.secret",
            "readonly/file",
            ".git/config",
        ] {
            fs::write(child.join(name), b"saved").unwrap();
        }

        let path = |name: &str| PathSelector::absolute(parent.join(name)).unwrap();
        let rule = |name, access| FilesystemRule::new(path(name), access);
        let policy = |rules: [FilesystemRule; 3]| {
            SandboxPolicy::new(
                FilesystemPolicy::restricted(
                    [
                        FilesystemRule::new(PathSelector::runtime(), Access::Read),
                        FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
                    ]
                    .into_iter()
                    .chain(rules),
                ),
                NetworkPolicy::disabled(),
            )
        };
        let outer = policy([
            FilesystemRule::new(PathSelector::absolute(&parent).unwrap(), Access::ReadWrite)
                .with_read_only_subpath(path("child/locked"))
                .unwrap(),
            rule("child/blocked", Access::Deny),
            FilesystemRule::absolute_glob(child.join("*.secret").to_str().unwrap(), Access::Deny)
                .unwrap(),
        ]);
        let inner = policy([
            rule("child", Access::ReadWrite),
            rule("child/readonly", Access::Read),
            rule("child/readonly/output", Access::ReadWrite),
        ]);
        let (request, limit) = if reverse {
            (outer, inner)
        } else {
            (inner, outer)
        };
        let ceiling = PolicyCeiling::new(limit, env.clone());
        let effective = compose(CompositionRequest::new(&request, &env, &ceiling)).unwrap();
        let script = r#"
            printf ok > "$1/output" || exit 10
            printf ok > "$1/readonly/output/result" || exit 11
            for name in locked readonly/file; do
                test "$(/bin/cat "$1/$name")" = saved || exit 12
                if printf bad > "$1/$name"; then exit 13; fi
            done
            for file in "$1/blocked/file" "$1/hidden.secret" "$2"; do
                if /bin/cat "$file"; then exit 14; fi
                if printf bad > "$file"; then exit 15; fi
            done
            if printf bad > "$1/.git/config"; then exit 16; fi
            exit 0
        "#;
        let command = CommandRequest::new(
            shell_command(script)
                .with_args([
                    "sh",
                    child.to_str().unwrap(),
                    parent.join("sibling").to_str().unwrap(),
                ])
                .unwrap(),
        )
        .with_working_directory(&work)
        .unwrap()
        .with_environment(env.clone())
        .with_stdio(StdioSpec::captured());
        let context = context_for_command(&work, Path::new("/bin/sh"));
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &context)
            .unwrap();
        let mut process = backend.spawn(prepared).unwrap();
        let mut error = String::new();
        process
            .stderr()
            .unwrap()
            .read_to_string(&mut error)
            .unwrap();
        let status = process.wait().unwrap();
        assert!(status.success(), "reverse={reverse}: {status:?} {error}");
        assert_eq!(
            fs::read(child.join("readonly/output/result")).unwrap(),
            b"ok"
        );
        assert_eq!(fs::read(child.join("output")).unwrap(), b"ok");
    }
}

#[test]
fn overlapping_temp_and_workspace_grants_preserve_both_sets_of_exclusions() {
    let backend = backend();
    for temp_is_outer in [true, false] {
        let temp = TempDir::new().unwrap();
        let outer = temp.path().canonicalize().unwrap();
        let inner = outer.join("inner");
        for root in [&outer, &inner] {
            fs::create_dir_all(root.join(".git")).unwrap();
            fs::write(root.join(".git/config"), b"saved").unwrap();
            fs::write(root.join("readonly"), b"saved").unwrap();
        }
        let (workspace, scratch) = if temp_is_outer {
            (&inner, &outer)
        } else {
            (&outer, &inner)
        };
        let grant = |selector, root: &Path| {
            FilesystemRule::new(selector, Access::ReadWrite)
                .with_read_only_subpath(PathSelector::absolute(root.join("readonly")).unwrap())
                .unwrap()
        };
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                grant(PathSelector::workspace_root(), workspace),
                grant(PathSelector::tmpdir(), scratch),
            ]),
            NetworkPolicy::disabled(),
        );
        let script = r#"
            for dir in "$@"; do
                printf ok > "$dir/output" || exit 10
                test "$(/bin/cat "$dir/readonly")" = saved || exit 11
                if printf bad > "$dir/readonly"; then exit 12; fi
                if printf bad > "$dir/.git/config"; then exit 13; fi
            done
        "#;
        let shell = shell_command(script)
            .with_args(["sh", outer.to_str().unwrap(), inner.to_str().unwrap()])
            .unwrap();
        let (command, effective, context) = request_for(workspace, &policy, shell);
        let context = context.with_tmpdir(scratch).unwrap();
        let prepared = backend
            .prepare(BackendRequest::new(&command, &effective), &context)
            .unwrap();
        let mut child = backend.spawn(prepared).unwrap();
        let mut error = String::new();
        child.stderr().unwrap().read_to_string(&mut error).unwrap();
        assert!(child.wait().unwrap().success(), "{error}");
        for root in [&outer, &inner] {
            assert_eq!(fs::read(root.join("output")).unwrap(), b"ok");
            assert_eq!(fs::read(root.join("readonly")).unwrap(), b"saved");
            assert_eq!(fs::read(root.join(".git/config")).unwrap(), b"saved");
        }
    }
}

#[test]
fn descriptor_mutations_are_restricted_even_with_a_writable_workspace() {
    let backend = backend();
    for mode in ["unrestricted", "read", "workspace"] {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let work = root.join("work");
        fs::create_dir(&work).unwrap();
        let file = root.join("data");
        fs::write(&file, b"preserve").unwrap();
        let empty = root.join("empty");
        File::create(&empty).unwrap();
        let reserve = work.join("reserve");
        let _owner = reserve_blocks(&reserve);
        let state = || {
            [&file, &empty, &reserve].map(|path| {
                let m = path.metadata().unwrap();
                (
                    fs::read(path).unwrap(),
                    m.blocks(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                )
            })
        };
        let original = state();
        assert!(original[2].1 > 0);
        let fs_policy = match mode {
            "unrestricted" => FilesystemPolicy::unrestricted(),
            _ => FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::absolute(&root).unwrap(), Access::Read),
                FilesystemRule::new(
                    PathSelector::workspace_root(),
                    if mode == "workspace" {
                        Access::ReadWrite
                    } else {
                        Access::Read
                    },
                ),
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
            ]),
        };
        let exe = std::env::current_exe().unwrap();
        let context = context_for_command(&work, &exe);
        let policy = policy_for_command(
            &SandboxPolicy::new(fs_policy, NetworkPolicy::disabled()),
            &exe,
        );
        let env = EnvironmentSpec::inherit_core()
            .with_var(PROBE, mode)
            .unwrap();
        let ceiling = PolicyCeiling::new(SandboxPolicy::full_access(), env.clone());
        let sandbox = compose(CompositionRequest::new(&policy, &env, &ceiling)).unwrap();
        let command = CommandRequest::new(
            CommandSpec::new(exe)
                .unwrap()
                .with_args(["--exact", "filesystem::descriptor_fixture", "--nocapture"])
                .unwrap(),
        )
        .with_environment(env)
        .with_working_directory(work)
        .unwrap()
        .with_stdio(StdioSpec::captured());
        let prepared = backend
            .prepare(BackendRequest::new(&command, &sandbox), &context)
            .unwrap();
        let mut child = backend.spawn(prepared).unwrap();
        let mut log = String::new();
        child.stdout().unwrap().read_to_string(&mut log).unwrap();
        child.stderr().unwrap().read_to_string(&mut log).unwrap();
        assert!(
            child.wait().unwrap().success() && log.contains("descriptor checks completed"),
            "{mode}: {log}"
        );
        let after = state();
        if mode != "unrestricted" {
            assert_eq!(after, original);
        } else {
            assert!(after[0].0.is_empty());
            if log.contains("no extent transfer support") {
                assert_eq!(after[1..], original[1..]);
            } else {
                assert!(after[1].1 > original[1].1 && after[2].1 < original[2].1);
            }
        }
    }
}

#[allow(unsafe_code)]
fn reserve_blocks(path: &Path) -> File {
    let file = File::create(path).unwrap();
    // Keep the host file open until verification to retain preallocation beyond EOF.
    let mut request = libc::fstore_t {
        fst_length: 64 * 1024,
        fst_offset: 0,
        fst_flags: libc::F_ALLOCATEALL,
        fst_bytesalloc: 0,
        fst_posmode: libc::F_PEOFPOSMODE,
    };
    // SAFETY: F_PREALLOCATE writes the allocation result into the live request.
    let status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &raw mut request) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    file
}

#[allow(unsafe_code)]
fn generation(file: &File) -> u32 {
    // SAFETY: attrlist is a C integer record. Only the generation count is requested.
    let mut attrs: libc::attrlist = unsafe { std::mem::zeroed() };
    attrs.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    attrs.commonattr = libc::ATTR_CMN_GEN_COUNT;
    let mut result = [0_u32; 2];
    let length = std::mem::size_of_val(&result);
    // SAFETY: the result holds the byte length and the requested u32 generation.
    let status = unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            (&raw mut attrs).cast(),
            result.as_mut_ptr().cast(),
            length,
            libc::FSOPT_ATTR_CMN_EXTENDED,
        )
    };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    assert_eq!(result[0] as usize, length);
    result[1]
}

#[test]
#[allow(unsafe_code)]
fn descriptor_fixture() {
    let Ok(mode) = std::env::var(PROBE) else {
        return;
    };
    let control = mode == "unrestricted";
    let open = |name| {
        let f = OpenOptions::new()
            .read(true)
            .write(control)
            .open(name)
            .unwrap();
        // SAFETY: F_GETFL takes no additional arguments and does not modify the file.
        let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(
            flags & libc::O_ACCMODE,
            if control {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            }
        );
        f
    };
    let data = open("../data");
    let reserve = open("reserve");
    let empty = open("../empty");
    let run = |file: &File, operation, arg: u32| {
        // SAFETY: both tested commands use one integer argument and live file descriptors.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), operation, arg) };
        let reason = io::Error::last_os_error();
        if !control {
            assert_eq!(rc, -1);
            assert_eq!(
                reason.raw_os_error(),
                Some(libc::EPERM),
                "operation {operation}"
            );
        } else if operation == libc::F_TRANSFEREXTENTS
            && rc == -1
            && matches!(reason.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP))
        {
            println!("no extent transfer support");
        } else {
            assert_eq!(rc, 0, "operation {operation}: {reason}");
        }
    };
    run(&data, MAKE_COMPRESSED, generation(&data));
    run(&reserve, libc::F_TRANSFEREXTENTS, empty.as_raw_fd() as u32);
    println!("descriptor checks completed");
}
