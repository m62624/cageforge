// SPDX-License-Identifier: Apache-2.0

//! Exercised by the existing native jobs, after helper provisioning.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod host {
    use cageforge::{NativeSandboxConfig, SandboxBuilder};

    pub(super) const OPTIONS: &[&str] = &[];
    pub(super) const PROGRAM: &str = "/bin/sh";
    pub(super) const COPY: &[&str] = &["-c", "printf sandbox > dist/result"];
    pub(super) const OUTPUT: &[&str] = &["-c", "printf sandbox; printf error >&2"];
    pub(super) const EXIT: &[&str] = &["-c", "exit 7"];

    pub(super) fn configure(builder: SandboxBuilder) -> (SandboxBuilder, NativeSandboxConfig) {
        let helpers = cageforge::Cageforge::helpers().embedded().unwrap();
        let config = NativeSandboxConfig::new().with_helpers(&helpers).unwrap();
        (builder, config)
    }
}

#[cfg(target_os = "windows")]
mod host {
    use cageforge::{NativeSandboxConfig, SandboxBuilder, WindowsSetupConfig};

    pub(super) const OPTIONS: &[&str] = &["--windows-os-pipes"];
    pub(super) const PROGRAM: &str = r"C:\Windows\System32\cmd.exe";
    pub(super) const COPY: &[&str] = &["/d", "/c", "copy", "/y", "input", r"dist\result"];
    pub(super) const OUTPUT: &[&str] = &["/d", "/c", "echo", "sandbox"];
    pub(super) const EXIT: &[&str] = &["/d", "/c", "exit", "7"];

    pub(super) fn configure(builder: SandboxBuilder) -> (SandboxBuilder, NativeSandboxConfig) {
        let helpers = cageforge::Cageforge::helpers().embedded().unwrap();
        let setup = WindowsSetupConfig::new().with_helpers(&helpers).unwrap();
        (
            builder.windows_os_pipes(),
            NativeSandboxConfig::new().with_setup(setup),
        )
    }
}

use std::fs;
use std::io::Read;
use std::process::Command;

use cageforge::Cageforge;
use host::{COPY, EXIT, OPTIONS, OUTPUT, PROGRAM};

#[test]
#[ignore = "native CI runs this explicitly after provisioning helpers"]
fn command_and_facade() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path();
    #[cfg(target_os = "macos")]
    let canonical = path.canonicalize().unwrap();
    #[cfg(target_os = "macos")]
    let path = canonical.as_path();
    fs::create_dir(path.join("dist")).unwrap();
    fs::write(path.join("input"), "sandbox").unwrap();
    fs::write(path.join("sandbox.toml"), "invalid").unwrap();
    let marker = path.join("dist/result");
    let cli = |operation: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cageforge-cli"));
        cmd.current_dir(path)
            .env_remove("CAGEFORGE_CONFIG")
            .arg(operation);
        cmd
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Cageforge::helpers()
        .embedded()
        .expect("provision before read-only diagnostics");
    // Host diagnostics ignore a broken launch config unless a profile is requested.
    let doctor = cli("doctor")
        .env("CAGEFORGE_CONFIG", path.join("sandbox.toml"))
        .output()
        .unwrap();
    assert!(doctor.status.success(), "{doctor:?}");
    assert!(String::from_utf8_lossy(&doctor.stdout).contains(std::env::consts::OS));
    assert!(!doctor.stdout.contains(&0x1b));
    #[cfg(target_os = "linux")]
    {
        let report = String::from_utf8(doctor.stdout).unwrap();
        let abi = report
            .lines()
            .find_map(|line| line.strip_prefix("Landlock ABI: "))
            .unwrap();
        assert!(abi == "unavailable" || abi.parse::<u32>().is_ok_and(|v| v > 0));
        assert!(report.contains("Offline networking (IP blocked): available"));
        // The optional feature must agree with a real policy check. The
        // service need not be running during either read-only operation.
        fs::write(
            path.join("ipc.toml"),
            include_str!("../../assets/linux-doctor.toml"),
        )
        .unwrap();
        let check = cli("check")
            .args([
                "--config",
                "ipc.toml",
                "--profile",
                "probe",
                "--",
                "/bin/echo",
            ])
            .output()
            .unwrap();
        if check.status.success() {
            assert!(report.contains("Offline Unix sockets (optional): available"));
            assert!(report.contains("Socket enforcement: Landlock (RESOLVE_UNIX)"));
        } else {
            assert!(
                String::from_utf8_lossy(&check.stderr)
                    .contains("linux_offline_unix_socket_unavailable"),
                "{check:?}"
            );
            assert!(report.contains("Offline Unix sockets (optional): unavailable"));
            assert!(!report.contains("Socket enforcement: Landlock"));
        }

        // Select the same verified executable through both routes. Comparing
        // filenames alone cannot tell how the backend made its choice.
        let helpers = Cageforge::helpers().resolve().unwrap();
        let bwrap = helpers.directory().join("bwrap");
        let incompatible = tempfile::tempdir().unwrap();
        let rejected = incompatible.path().join("bwrap");
        fs::copy("/bin/false", &rejected).unwrap();
        for (search, system, embedded) in [
            (
                helpers.directory(),
                format!("selected ({bwrap:?})"),
                format!("SHA-256 verified ({bwrap:?})"),
            ),
            (
                path,
                "no usable executable on PATH".into(),
                format!("selected ({bwrap:?})"),
            ),
            (
                incompatible.path(),
                format!("compatibility check failed ({rejected:?})"),
                format!("selected ({bwrap:?})"),
            ),
        ] {
            let result = cli("doctor").env("PATH", search).output().unwrap();
            assert!(result.status.success(), "{result:?}");
            let text = String::from_utf8_lossy(&result.stdout);
            assert!(text.contains(&format!("System bwrap: {system}")), "{text}");
            assert!(
                text.contains(&format!("Embedded bwrap: {embedded}")),
                "{text}"
            );
        }
    }
    #[cfg(not(windows))]
    let colored = cli("doctor").args(["--color", "always"]).output().unwrap();
    // A healthy MXC host can have no ACL installation. Check the color of
    // the selected command's success, independent of optional setup status.
    #[cfg(windows)]
    let colored = cli("check")
        .args(["--color", "always"])
        .args(OPTIONS)
        .args(["--", PROGRAM])
        .args(OUTPUT)
        .output()
        .unwrap();
    assert!(colored.status.success(), "{colored:?}");
    assert!(String::from_utf8_lossy(&colored.stdout).contains("\x1b[32mOK\x1b[0m"));
    let preflight = cli("check")
        .args(OPTIONS)
        .args(["--approval-mode", "preflight", "--", PROGRAM])
        .args(OUTPUT)
        .output()
        .unwrap();
    assert!(preflight.status.success(), "{preflight:?}");
    insta::assert_snapshot!(String::from_utf8(preflight.stdout).unwrap(), @r"
    Approval required for this command.
    OK: native preparation for command. No workload started or permission granted.
    ");
    let child = cli("run")
        .args(["--color", "always"])
        .args(OPTIONS)
        .args(["--", PROGRAM])
        .args(OUTPUT)
        .output()
        .unwrap();
    assert!(child.status.success(), "{child:?}");
    assert_eq!(String::from_utf8_lossy(&child.stdout).trim(), "sandbox");
    #[cfg(unix)]
    assert_eq!(child.stderr, b"error");

    // The command sees the file directory. A same-named input in the
    // caller's working directory must never be selected by accident.
    let settings = super::helpers::private_directory()
        .tempdir_in(path.parent().unwrap())
        .unwrap();
    fs::create_dir(settings.path().join("dist")).unwrap();
    fs::write(settings.path().join("input"), "from-file").unwrap();
    #[cfg(windows)]
    let read = ["/d", "/c", "type", "input"].as_slice();
    #[cfg(unix)]
    let read = ["-c", "cat input"].as_slice();
    let config = settings.path().join("trusted.toml");
    fs::write(
        &config,
        include_str!("../../../cageforge-config/examples/minimal-policy.toml"),
    )
    .unwrap();
    for action in ["check", "run"] {
        let result = cli(action)
            .env("CAGEFORGE_CONFIG", path.join("sandbox.toml"))
            .arg("--config")
            .arg(&config)
            .args(["--", PROGRAM])
            .args(read)
            .output()
            .unwrap();
        assert!(result.status.success(), "{action}: {result:?}");
        if action == "run" {
            assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "from-file");
        }
    }
    // Keep the source and the independent manifest outside both workspaces.
    // The selected helpers must work even if the default cache is unusable.
    let resources = super::helpers::private_directory()
        .tempdir_in(path.parent().unwrap())
        .unwrap();
    let (selected, pins) = super::helpers::unpacked_helpers(resources.path());
    #[cfg(unix)]
    let blocked = resources.path().join("not-a-directory");
    #[cfg(unix)]
    fs::write(&blocked, b"unavailable").unwrap();
    let selected_cli = |action: &str| {
        let mut command = cli(action);
        #[cfg(unix)]
        command.env("HOME", &blocked).env("XDG_DATA_HOME", &blocked);
        command
            .arg("--helpers-dir")
            .arg(selected.directory())
            .arg("--trusted-manifest")
            .arg(&pins);
        command
    };
    let result = selected_cli("doctor")
        .env("CAGEFORGE_CONFIG", path.join("sandbox.toml"))
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("System files: Minimal"));
    assert!(
        String::from_utf8_lossy(&result.stdout).contains(selected.directory().to_str().unwrap()),
        "{result:?}"
    );
    let review = settings.path().join("review.toml");
    fs::write(
        &review,
        concat!(
            include_str!("../../../cageforge-config/examples/minimal-policy.toml"),
            "\n[profiles.read-only.approval]\nmode = \"on-demand\"\n"
        ),
    )
    .unwrap();
    let result = selected_cli("check")
        .env("CAGEFORGE_CONFIG", &review)
        .args(["--profile", "read-only"])
        .arg("--request-read")
        .arg(path.join("input"))
        .args(["--", PROGRAM])
        .args(read)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("No workload started"));
    let result = selected_cli("run")
        .env("CAGEFORGE_CONFIG", path.join("sandbox.toml"))
        .arg("--config")
        .arg(&config)
        .args(["--profile", "read-only"])
        .args(["--", PROGRAM])
        .args(read)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "from-file");
    fs::write(&pins, b"{}").unwrap();
    for action in ["check", "run"] {
        let result = selected_cli(action)
            .args(OPTIONS)
            .args(["--", PROGRAM])
            .args(OUTPUT)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("helper_invalid_manifest"),
            "{result:?}"
        );
        assert!(result.stdout.is_empty());
    }
    let denied_write = cli("run")
        .env("CAGEFORGE_CONFIG", &config)
        .args(["--", PROGRAM])
        .args(COPY)
        .output()
        .unwrap();
    assert!(!denied_write.status.success(), "{denied_write:?}");
    assert!(!settings.path().join("dist/result").exists());
    assert!(!marker.exists());

    // The same argv writes the marker in the positive control below.
    let no_file = cli("run")
        .args(["--profile", "read-write", "--", PROGRAM])
        .args(COPY)
        .output()
        .unwrap();
    assert_eq!(no_file.status.code(), Some(2), "{no_file:?}");
    assert!(String::from_utf8_lossy(&no_file.stderr).contains("CAGEFORGE_CONFIG"));
    assert!(!marker.exists());

    #[cfg(windows)]
    if cageforge::WindowsBackend::select_mode(cageforge::WindowsBackendMode::Auto).unwrap()
        == cageforge::WindowsBackendMode::Mxc
    {
        let strict = cli("check")
            .args(OPTIONS)
            .args(["--read", ".", "--read-write", "dist", "--", PROGRAM])
            .args(COPY)
            .output()
            .unwrap();
        assert!(!strict.status.success());
        assert!(
            String::from_utf8_lossy(&strict.stderr).contains("MXC cannot isolate Unix sockets"),
            "{strict:?}"
        );
        assert!(!marker.exists());
    }
    for action in ["check", "explain", "run"] {
        let mut write = cli(action);
        write.args(OPTIONS);
        #[cfg(windows)]
        write.arg("--windows-os-sockets");
        let result = write
            .args(["--read", ".", "--read-write", "dist", "--", PROGRAM])
            .args(COPY)
            .output()
            .unwrap();
        assert!(result.status.success(), "{action}: {result:?}");
        assert_eq!(marker.exists(), action == "run");
    }
    assert_eq!(fs::read(&marker).unwrap(), b"sandbox");
    fs::remove_file(&marker).unwrap();
    let denied = cli("run")
        .args(OPTIONS)
        .args(["--read", "."])
        .args(["--", PROGRAM])
        .args(COPY)
        .output()
        .unwrap();
    assert!(!denied.status.success(), "{denied:?}");
    assert!(!marker.exists());

    #[cfg(target_os = "windows")]
    {
        let strict = cli("check")
            .args(["--", PROGRAM])
            .args(OUTPUT)
            .output()
            .unwrap();
        assert!(!strict.status.success(), "{strict:?}");
    }

    let (builder, config) = host::configure(
        Cageforge::builder()
            .current_dir(path)
            .path(path, cageforge::Access::Read),
    );
    let runtime = builder.build_with(config).unwrap();
    let inline = Cageforge::command(PROGRAM).helpers(&selected).args(OUTPUT);
    #[cfg(windows)]
    let inline = inline.windows_os_pipes();
    let explicit = inline.output().unwrap();
    assert!(explicit.status.success(), "{explicit:?}");
    assert_eq!(String::from_utf8_lossy(&explicit.stdout).trim(), "sandbox");
    assert!(matches!(
        runtime.command(PROGRAM).helpers(&selected).plan(),
        Err(cageforge::RunError::LockedProfile)
    ));
    let output = runtime.command(PROGRAM).args(OUTPUT).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "sandbox");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(output.stderr, b"error");
    assert!(!output.stdout_truncated && !output.stderr_truncated);
    let status = runtime.command(PROGRAM).args(EXIT).status().unwrap();
    assert_eq!(status.code(), Some(7));
    let mut child = runtime.command(PROGRAM).args(OUTPUT).spawn().unwrap();
    let mut line = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut line)
        .unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(line.trim(), "sandbox");

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // Each stream exceeds both a pipe buffer and the capture bound.
        let large = runtime.command(PROGRAM).args(["-c", "i=0; while [ $i -lt 257 ]; do printf '%04096d' 0; printf '%04096d' 0 >&2; i=$((i+1)); done"]).output().unwrap();
        assert!(large.status.success());
        assert!(large.stdout_truncated && large.stderr_truncated);
        assert_eq!(large.stdout.len(), 1024 * 1024);
        assert_eq!(large.stderr.len(), 1024 * 1024);
    }
}
