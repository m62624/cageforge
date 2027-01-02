// SPDX-License-Identifier: Apache-2.0

//! Configuration and live background cleanup in an owner-scoped ACL setup.

use std::ffi::OsStr;
use std::fs;
use std::os::windows::fs::{OpenOptionsExt, symlink_dir, symlink_file};
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cageforge_backend_api::{
    Backend, BackendRequest, PreparedExecution, SandboxChild, SandboxExecutionError,
};
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec, StdioMode, StdioSpec};
use cageforge_policy::{
    Access, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathResolutionContext, PathSelector,
    SandboxPolicy, WindowsNamedPipeMode,
};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
use cageforge_windows::{
    BackendDiagnostic, WindowsMaintenanceSettings, WindowsSetup, WindowsSetupError,
    WindowsSetupStatus, WindowsSetupTarget,
};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

use super::{
    END_TO_END_PROBE_TIMEOUT, checkpoint, read_cache_once, request_with_runtime,
    volume_dacl::Snapshot, with_test_setup,
};

#[test]
fn acl_settings_follow_the_installation_and_reject_stale_edits() {
    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, temp, setup| {
        let directory = setup.state_directory().unwrap();
        assert!(directory.starts_with(temp.join("state")));
        let path = directory.join("maintenance.toml");
        let database = directory.join("capabilities.db");
        let before = fs::read(&database).unwrap();
        let installed = setup.maintenance().unwrap();
        assert_eq!(installed.path(), path);
        assert_eq!(
            fs::read(&path).unwrap(),
            include_bytes!("../../examples/maintenance.toml")
        );
        assert!(!installed.uses_defaults());
        assert!(installed.issue().is_none());
        assert_eq!(installed.last_cleanup_unix_seconds(), None);
        assert_eq!(installed.deferred_records(), 0);
        assert_eq!(fs::read(&database).unwrap(), before);

        // Recreate a power loss before first publication. Status and stale
        // writers leave the protected partial file exactly as they found it.
        let pending = directory.join("maintenance.toml.next");
        fs::rename(&path, &pending).unwrap();
        fs::write(&pending, b"partial").unwrap();
        let defaults = setup.maintenance().unwrap();
        assert!(defaults.uses_defaults());
        assert!(defaults.settings().enabled());
        assert_eq!(defaults.settings().unused_days(), 30);
        assert!(!path.exists());
        assert!(matches!(
            setup.update_maintenance(installed.settings().clone()),
            Err(WindowsSetupError::MaintenanceConflict)
        ));
        assert!(!path.exists());
        assert_eq!(fs::read(&pending).unwrap(), b"partial");
        let saved = setup
            .update_maintenance(defaults.settings().clone().with_enabled(false))
            .unwrap();
        assert!(!saved.settings().enabled());
        assert!(!saved.uses_defaults());
        assert!(!pending.exists());
        assert_eq!(saved, setup.maintenance().unwrap());

        let edited = "# local\n[acl.cleanup]\nenabled = false\nunused_days = 5 # days\n";
        fs::write(&path, edited).unwrap();
        assert!(matches!(
            setup.update_maintenance(saved.settings().clone().with_idle_seconds(2)),
            Err(WindowsSetupError::MaintenanceConflict)
        ));
        let partial = setup.maintenance().unwrap();
        assert_eq!(partial.settings().unused_days(), 5);
        assert_eq!(partial.settings().check_interval_hours(), 24);
        let proposed = partial.settings().clone().with_target_database_mib(512);
        let invalid = setup.update_maintenance(proposed).unwrap_err();
        assert_eq!(
            invalid.diagnostic_report().code,
            "windows_setup_maintenance_invalid"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        let updated = setup
            .update_maintenance(partial.settings().clone().with_unused_days(7))
            .unwrap();
        assert!(!updated.settings().enabled());
        assert_eq!(fs::read_to_string(&path).unwrap(), edited.replace('5', "7"));

        let pinned = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        let attempt = setup.update_maintenance(updated.settings().clone().with_unused_days(9));
        drop(pinned);
        assert!(matches!(
            attempt,
            Err(WindowsSetupError::MaintenanceFile { .. })
        ));
        assert_eq!(updated, setup.maintenance().unwrap());
        assert!(!pending.exists());

        concurrent_updates(setup, updated.settings());
        reject_substitution(setup, &path, temp);

        let oversized = vec![b' '; 65_537];
        fs::write(&path, &oversized).unwrap();
        let paused = setup.maintenance().unwrap();
        assert!(paused.issue().unwrap().contains("64 KiB"));
        assert!(matches!(
            setup.update_maintenance(paused.settings().clone()),
            Err(WindowsSetupError::MaintenanceInvalid { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), oversized);

        fs::write(&path, "[acl.cleanup]\ntarget_database_mib = 900").unwrap();
        let paused = setup.maintenance().unwrap();
        assert!(paused.issue().unwrap().contains("target_database_mib"));
        assert!(!paused.uses_defaults());
        let workspace = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        read_cache_once(backend, workspace.path(), cache.path());
        let repaired = setup
            .update_maintenance(paused.settings().clone().with_enabled(false))
            .unwrap();
        assert!(repaired.issue().is_none());
        assert!(!repaired.settings().enabled());
        setup
            .prune(None, false)
            .expect("manual prune while automatic cleanup is disabled");

        let bytes = fs::read(&path).unwrap();
        setup.install_for(WindowsSetupTarget::Acl).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(!setup.maintenance().unwrap().settings().enabled());
        setup.uninstall().unwrap();
        assert!(!path.exists());
    });
}

fn concurrent_updates(setup: &WindowsSetup, current: &WindowsMaintenanceSettings) {
    let barrier = Barrier::new(3);
    let (results, observed) = thread::scope(|scope| {
        let writers = [11, 17].map(|days| {
            let barrier = &barrier;
            let proposal = current.clone().with_unused_days(days);
            scope.spawn(move || {
                barrier.wait();
                setup.update_maintenance(proposal)
            })
        });
        barrier.wait();
        let observed = setup.maintenance().unwrap();
        (writers.map(|writer| writer.join().unwrap()), observed)
    });
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{results:?}"
    );
    let conflict = results
        .iter()
        .find_map(|result| result.as_ref().err())
        .unwrap();
    assert_eq!(
        conflict.diagnostic_report().code,
        "windows_setup_maintenance_conflict"
    );
    let saved = setup.maintenance().unwrap();
    assert!(observed.issue().is_none());
    assert!(!observed.uses_defaults());
    assert!(observed.settings() == current || observed == saved);
    assert_eq!(
        results.into_iter().find_map(Result::ok),
        Some(saved.clone())
    );
    assert!([11, 17].contains(&saved.settings().unused_days()));
    assert!(!saved.settings().enabled());
}

fn reject_substitution(setup: &WindowsSetup, path: &Path, temp: &Path) {
    let settings = setup.maintenance().unwrap().settings().clone();
    let bytes = fs::read(path).unwrap();
    let other = temp.join("other.toml");
    fs::hard_link(path, &other).unwrap();
    let read = setup.maintenance();
    let update = setup.update_maintenance(settings.clone());
    fs::remove_file(&other).unwrap();
    assert!(matches!(
        read,
        Err(WindowsSetupError::MaintenanceFile { .. })
    ));
    assert!(matches!(
        update,
        Err(WindowsSetupError::MaintenanceFile { .. })
    ));
    assert_eq!(fs::read(path).unwrap(), bytes);

    let saved = temp.join("saved.toml");
    fs::rename(path, &saved).unwrap();
    fs::write(&other, b"other").unwrap();
    symlink_file(&other, path).unwrap();
    let read = setup.maintenance();
    let update = setup.update_maintenance(settings.clone());
    fs::remove_file(path).unwrap();
    fs::rename(&saved, path).unwrap();
    assert!(matches!(
        read,
        Err(WindowsSetupError::MaintenanceFile { .. })
    ));
    assert!(matches!(
        update,
        Err(WindowsSetupError::MaintenanceFile { .. })
    ));
    assert_eq!(fs::read(&other).unwrap(), b"other");

    let pending = path.with_extension("toml.next");
    symlink_file(&other, &pending).unwrap();
    let update = setup.update_maintenance(settings.clone().with_unused_days(12));
    assert!(fs::symlink_metadata(&pending).unwrap().is_symlink());
    fs::remove_file(&pending).unwrap();
    assert!(matches!(
        update,
        Err(WindowsSetupError::MaintenanceFile { .. })
    ));
    assert_eq!(fs::read(&other).unwrap(), b"other");
    assert_eq!(fs::read(path).unwrap(), bytes);

    let alias = temp.join("alias");
    symlink_dir(temp.join("state"), &alias).unwrap();
    let redirected =
        WindowsSetup::new(setup.config().clone().with_state_directory(&alias).unwrap());
    assert!(redirected.maintenance().is_err());
    assert!(redirected.update_maintenance(settings).is_err());
    assert_eq!(fs::read(path).unwrap(), bytes);
    fs::remove_dir(alias).unwrap();
    assert!(matches!(
        setup.status().unwrap(),
        WindowsSetupStatus::Ready(_)
    ));
}

fn pause_cleanup(setup: &WindowsSetup) -> WindowsMaintenanceSettings {
    let settings = setup.maintenance().unwrap().settings().clone();
    setup
        .update_maintenance(settings.with_enabled(false))
        .unwrap()
        .settings()
        .clone()
}

fn expire_and_resume(setup: &WindowsSetup, disabled: WindowsMaintenanceSettings) {
    checkpoint::expire_policies(&setup.state_directory().unwrap().join("capabilities.db"));
    let settings = disabled
        .with_enabled(true)
        .with_idle_seconds(0)
        .with_unused_days(1);
    let ready = setup.update_maintenance(settings).unwrap();
    assert_eq!(ready.last_cleanup_unix_seconds(), None);
}

fn reader_project(root: &Path) -> PathBuf {
    fs::copy(
        env!("CARGO_BIN_EXE_cageforge-windows-test-fixture"),
        root.join("probe.exe"),
    )
    .unwrap();
    let file = root.join("sample.txt");
    fs::write(&file, "0").unwrap();
    file
}

#[test]
fn an_open_acl_session_allows_cleanup_and_reuse_of_an_independent_project() {
    check_session_cleanup(NetworkPolicy::disabled());
}

pub(super) fn check_session_cleanup(network: NetworkPolicy) {
    let projects = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let samples = projects.each_ref().map(|root| reader_project(root.path()));
    let outside = tempfile::tempdir().unwrap();
    let unrelated = outside.path().join("outside.txt");
    fs::write(&unrelated, "outside").unwrap();
    let original = Snapshot::read(&samples[0]);
    let [allowed, denied] = ["allowed", "denied"].map(|name| outside.path().join(name));
    fs::write(&allowed, b"0").unwrap();
    fs::write(&denied, b"denied").unwrap();
    let snapshot = || [outside.path(), &unrelated, &allowed, &denied].map(Snapshot::read);
    let before = snapshot();
    let check_files = |backend: &dyn Backend| {
        check_file_ceiling(
            backend,
            projects[0].path(),
            &network,
            [&allowed, &unrelated, &denied],
        );
        let current = snapshot();
        assert_eq!(current[..2], before[..2], "parent and unrequested neighbor");
        assert_ne!(current[2], before[2], "file grant");
        assert_ne!(current[3], before[3], "explicit denial");
    };
    // Check the exact allowed bytes, denied sibling and unrelated reads,
    // and denied writes to all three files inside each actual sandbox.
    let check = |backend: &dyn Backend, own: usize| {
        let root = projects[own].path();
        let command = CommandSpec::new(root.join("probe.exe"))
            .unwrap()
            .with_args([
                OsStr::new("--tree-child"),
                OsStr::new("1"),
                samples[own].as_os_str(),
                samples[1 - own].as_os_str(),
                unrelated.as_os_str(),
            ])
            .unwrap();
        let (request, effective, context) = request_with_runtime(
            root,
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
            ]),
            network
                .clone()
                .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
                .unwrap(),
            command,
            EnvironmentSpec::inherit_core(),
            cageforge_windows::windows_runtime_roots()[0].clone(),
        );
        let mut child = backend
            .launch(BackendRequest::new(&request, &effective), &context)
            .unwrap();
        let status = child.wait().unwrap();
        let mut errors = String::new();
        child.stderr().unwrap().read_to_string(&mut errors).unwrap();
        assert!(status.success(), "project {own}: {status}, {errors}");
    };

    with_test_setup(END_TO_END_PROBE_TIMEOUT, |backend, _, setup| {
        let disabled = pause_cleanup(setup);
        check_files(&backend);
        expire_and_resume(setup, disabled);
        // An active policy would defer restoration of the explicit deny.
        let idle = backend.session_instance().unwrap().unwrap();
        let deadline = Instant::now() + END_TO_END_PROBE_TIMEOUT;
        loop {
            let status = setup.maintenance().unwrap();
            if status.last_cleanup_unix_seconds().is_some() {
                assert_eq!(status.deferred_records(), 0);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "cleanup did not finish: {status:?}"
            );
            thread::sleep(Duration::from_millis(100));
        }
        drop(idle);
        assert!(setup.stats().unwrap().projects.is_empty());
        assert_eq!(snapshot(), before);
        assert_eq!(Snapshot::read(&samples[0]), original);

        let disabled = pause_cleanup(setup);
        check(&backend, 0);
        assert_ne!(Snapshot::read(&samples[0]), original);
        let first = setup.stats().unwrap();
        assert_eq!(first.projects.len(), 1);
        let old = &first.projects[0].id;
        expire_and_resume(setup, disabled);

        let session = backend.session_instance().unwrap().unwrap();
        check(session.as_ref(), 1);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let stats = setup.stats().unwrap();
            if stats.projects.iter().all(|project| project.id != *old) {
                assert_eq!(stats.projects.len(), 1);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "old project still retained: {stats:?}"
            );
            thread::sleep(Duration::from_millis(250));
        }
        assert_eq!(Snapshot::read(&samples[0]), original);
        assert_eq!(fs::read(&samples[0]).unwrap(), b"0");
        check(session.as_ref(), 1);
        check(&backend, 0);
        assert!(
            setup
                .stats()
                .unwrap()
                .projects
                .iter()
                .any(|project| project.id == *old)
        );
        check(session.as_ref(), 1);
        drop(session);
        check_files(&backend);
        drop(backend);
        super::assert_recovered(setup);
    });
    assert_eq!(Snapshot::read(&samples[0]), original);
    assert_eq!(snapshot(), before);
    assert_eq!(fs::read(allowed).unwrap(), b"0");
    assert_eq!(fs::read(unrelated).unwrap(), b"outside");
    assert_eq!(fs::read(denied).unwrap(), b"denied");
}

fn check_file_ceiling(
    backend: &dyn Backend,
    root: &Path,
    network: &NetworkPolicy,
    [allowed, neighbor, denied]: [&Path; 3],
) {
    let command = CommandRequest::from_argv([
        root.join("probe.exe").as_os_str(),
        OsStr::new("--tree-child"),
        OsStr::new("1"),
        allowed.as_os_str(),
        neighbor.as_os_str(),
        denied.as_os_str(),
    ])
    .unwrap()
    .with_working_directory(root)
    .unwrap();
    let context = PathResolutionContext::new()
        .with_workspace_root(root)
        .unwrap()
        .with_minimal_path(&cageforge_windows::windows_runtime_roots()[0])
        .unwrap()
        .with_current_directory(root)
        .unwrap();
    let rule =
        |path: &Path, access| FilesystemRule::new(PathSelector::absolute(path).unwrap(), access);
    let policy = |scope, exception| {
        SandboxPolicy::new(
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
                scope,
                exception,
            ]),
            network
                .clone()
                .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
                .unwrap(),
        )
    };
    let request = policy(rule(allowed, Access::Read), rule(denied, Access::Read));
    let limit = PolicyCeiling::new(
        policy(
            rule(allowed.parent().unwrap(), Access::Read),
            rule(denied, Access::Deny),
        ),
        command.environment().clone(),
    );
    let effective = compose(CompositionRequest::new(
        &request,
        command.environment(),
        &limit,
    ))
    .unwrap();
    let mut child = backend
        .launch(BackendRequest::new(&command, &effective), &context)
        .unwrap();
    let status = child.wait().unwrap();
    let mut errors = String::new();
    child.stderr().unwrap().read_to_string(&mut errors).unwrap();
    assert!(status.success(), "{status}, {errors}");
}

#[test]
fn active_oneshot_and_session_keep_shared_access_during_cleanup() {
    let timeout = Duration::from_secs(120);
    with_test_setup(timeout, |backend, temp, setup| {
        let disabled = pause_cleanup(setup);
        let roots = ["oneshot", "session", "retired", "shared"].map(|name| temp.join(name));
        let files = roots.each_ref().map(|root| {
            fs::create_dir(root).unwrap();
            if root != &roots[3] {
                return reader_project(root);
            }
            let sample = root.join("sample.txt");
            fs::write(&sample, "1").unwrap();
            sample
        });
        let launch = |host: &dyn Backend, own: usize| {
            let mut rules = vec![
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
            ];
            let (count, second, denied) = if own == 2 {
                ("1", 0, 1)
            } else {
                rules.push(FilesystemRule::new(
                    PathSelector::absolute(&roots[3]).unwrap(),
                    Access::Read,
                ));
                ("2", 3, 1 - own)
            };
            let command = CommandSpec::new(roots[own].join("probe.exe"))
                .unwrap()
                .with_args([
                    OsStr::new("--tree-reader"),
                    OsStr::new(count),
                    files[own].as_os_str(),
                    files[second].as_os_str(),
                    files[denied].as_os_str(),
                ])
                .unwrap();
            let (request, effective, context) = request_with_runtime(
                &roots[own],
                FilesystemPolicy::restricted(rules),
                NetworkPolicy::disabled()
                    .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
                    .unwrap(),
                command,
                EnvironmentSpec::inherit_core(),
                cageforge_windows::windows_runtime_roots()[0].clone(),
            );
            let request = request.with_stdio(StdioSpec::captured().with_stdin(StdioMode::Pipe));
            host.launch(BackendRequest::new(&request, &effective), &context)
                .unwrap()
        };
        // The fixture checks exact allowed bytes, sibling isolation and no writes.
        // Signal 2 repeats the checks in a newly spawned descendant.
        let probe = |child: &mut dyn SandboxChild<Error = SandboxExecutionError>, signal: u8| {
            child.stdin().unwrap().write_all(&[signal]).unwrap();
            if signal == 0 {
                assert!(child.wait().unwrap().success());
                return;
            }
            let mut ack = [0];
            if let Err(error) = child.stdout().unwrap().read_exact(&mut ack) {
                let mut detail = String::new();
                child.stderr().unwrap().read_to_string(&mut detail).unwrap();
                panic!("reader signal {signal}: {error}: {detail}");
            }
            assert_eq!(ack, [signal]);
        };
        let original = Snapshot::read(&files[2]);
        {
            let mut retired = launch(&backend, 2);
            probe(&mut *retired, 1);
            probe(&mut *retired, 0);
        }
        let old = setup.stats().unwrap().projects;
        assert_eq!(old.len(), 1);
        let session = backend.session_instance().unwrap().unwrap();
        let mut readers = [launch(&backend, 0), launch(session.as_ref(), 1)];
        for child in &mut readers {
            probe(&mut **child, 1);
        }
        let mut active = setup.stats().unwrap().projects;
        assert_eq!(active.len(), 3);
        active.retain(|project| project.id != old[0].id);
        assert_eq!(active.len(), 2);
        let before = files.each_ref().map(|path| Snapshot::read(path));
        assert_ne!(before[2], original);

        // Expire every policy at once. The live readers are gated on stdin
        // while the host edits the settled metadata with cleanup disabled.
        let sweep =
            |readers: &mut [Box<dyn SandboxChild<Error = SandboxExecutionError> + Send>],
             disabled| {
                expire_and_resume(setup, disabled);
                // Wake the installation's waiter without refreshing either policy.
                let _wake = backend.session_instance().unwrap().unwrap();
                let deadline = Instant::now() + Duration::from_secs(15);
                loop {
                    for child in &mut *readers {
                        probe(&mut **child, 2);
                    }
                    let status = setup.maintenance().unwrap();
                    if status.last_cleanup_unix_seconds().is_some() {
                        return status;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "cleanup did not finish: {status:?}"
                    );
                    thread::sleep(Duration::from_millis(100));
                }
            };
        let status = sweep(&mut readers, disabled);
        assert_eq!(status.deferred_records(), 0);
        assert_eq!(setup.stats().unwrap().projects, active);
        assert_eq!(Snapshot::read(&files[2]), original);
        for i in [0, 1, 3] {
            assert_eq!(Snapshot::read(&files[i]), before[i]);
        }
        // Let the OneShot expire while the session still depends on the
        // shared folder. A shared DACL cannot be reduced under a live reader.
        let [mut oneshot, session_child] = readers;
        probe(&mut *oneshot, 1);
        probe(&mut *oneshot, 0);
        drop(oneshot);
        let mut remaining = [session_child];
        let status = sweep(&mut remaining, pause_cleanup(setup));
        assert!(status.deferred_records() > 0);
        for i in [1, 3] {
            assert_eq!(Snapshot::read(&files[i]), before[i]);
        }
        for signal in [1, 2, 0] {
            probe(&mut *remaining[0], signal);
        }
    });
}
