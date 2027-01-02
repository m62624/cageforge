// SPDX-License-Identifier: Apache-2.0

#[cfg(target_os = "windows")]
mod gui;
#[cfg(target_os = "windows")]
mod nested_cmd;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(target_os = "windows")]
use std::process::Command;
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::ffi::OsStrExt;
#[cfg(target_os = "windows")]
use std::os::windows::io::{FromRawHandle, OwnedHandle};

#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_PRIVILEGE_NOT_HELD, GetLastError, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::NetworkManagement::WNet::{
    NETRESOURCEW, RESOURCETYPE_DISK, WNetAddConnection2W, WNetCancelConnection2W,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NO_PROXY, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
    WinHttpOpenRequest, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Networking::WinInet::{
    HttpOpenRequestW, HttpSendRequestW, INTERNET_FLAG_NO_CACHE_WRITE, INTERNET_FLAG_RELOAD,
    INTERNET_OPEN_TYPE_DIRECT, INTERNET_OPTION_CONNECT_TIMEOUT, INTERNET_SERVICE_HTTP,
    InternetCloseHandle, InternetConnectW, InternetOpenW, InternetSetOptionW,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, DESKTOP_CREATEWINDOW, GetThreadDesktop,
    GetUserObjectInformationW, UOI_NAME,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Threading::{
    CREATE_PROCESS_LOGON_FLAGS, CREATE_SUSPENDED, CreateProcessWithTokenW, EVENT_MODIFY_STATE,
    GetCurrentProcess, GetCurrentThreadId, GetExitCodeProcess, OpenEventW, OpenProcessToken,
    PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

const MODE: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_MODE";
const DENIED_READ: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_READ";
const DENIED_READ_ADS: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_READ_ADS";
const DENIED_READ_DEVICE: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_READ_DEVICE";
const DENIED_WRITE: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_DENIED_WRITE";
const PROGRESS: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_PROGRESS";
const NETWORK_TARGET: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NETWORK_TARGET";
#[cfg(target_os = "windows")]
const NAMED_PIPE_ALLOWED: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NAMED_PIPE_ALLOWED";
#[cfg(target_os = "windows")]
const NAMED_PIPE_DENIED: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_NAMED_PIPE_DENIED";
// Keep the fixture's socket timeout above the native network probe budget so a
// slow Windows/WFP handshake is reported by the sandbox boundary instead of
// being converted into a misleading empty EOF.
const FIXTURE_IO_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(target_os = "windows")]
const UNRELATED_NAMED_OBJECT: &str = "CAGEFORGE_WINDOWS_SANDBOX_FIXTURE_UNRELATED_NAMED_OBJECT";

fn main() -> ExitCode {
    let result = match std::env::args_os().nth(1).as_deref() {
        #[cfg(target_os = "windows")]
        Some(argument) if argument == "--desktop-name" => {
            current_desktop_name().map(|name| println!("{name}"))
        }
        #[cfg(target_os = "windows")]
        Some(argument) if argument == "--assert-desktop" => {
            current_desktop_name().and_then(|name| {
                if std::env::args_os().nth(2).as_deref() == Some(std::ffi::OsStr::new(&name)) {
                    Ok(())
                } else {
                    Err("child desktop differs from parent".to_string())
                }
            })
        }
        #[cfg(target_os = "windows")]
        Some(argument) if argument == "--gui-smoke" => gui::smoke(false),
        #[cfg(target_os = "windows")]
        Some(argument) if argument == "--gui-proxy" => gui::proxy(),
        #[cfg(target_os = "windows")]
        Some(argument) if argument == "--gui-window" => gui::interactive(),
        #[cfg(target_os = "windows")]
        Some(argument) if argument == "--nested-cmd" => nested_cmd::run(),
        Some(argument) if argument == "--tree-reader" => tree_reader(),
        Some(argument) if argument == "--tree-child" => check_trees(),
        Some(argument) if argument == "--tree-exec" => tree_exec(),
        Some(argument) if argument == "--parallel-file-grants" => parallel_file_grants(),
        Some(argument) if argument == "--project-access" => project_access(),
        Some(argument) if argument == "--file-root-probe" => file_root_probe(),
        Some(argument) if argument == "--directory-listing-probe" => directory_listing_probe(),
        Some(argument) if argument == "--process-broker-child" => process_broker_child(),
        Some(argument) if argument == "--shell-activation-child" => shell_activation_child(),
        _ => run(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cageforge-windows-test-fixture: {error}");
            ExitCode::from(1)
        }
    }
}

// Start a second executable through the sandboxed parent, outside the
// host's initial program check. A child failure is not an access denial.
fn tree_exec() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let program = args.next().ok_or("missing tree executable")?;
    let result = std::process::Command::new(program)
        .arg("--tree-child")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .status();
    match result {
        Ok(status) if status.success() => println!("started"),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => println!("denied"),
        other => return Err(format!("tree executable: {other:?}")),
    }
    Ok(())
}

fn check_trees() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let (count, writable) = match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("1") => (1, false),
        Some("2") => (2, false),
        Some("2-write") => (2, true),
        _ => return Err("invalid tree count".into()),
    };
    let files = args.map(PathBuf::from).collect::<Vec<_>>();
    if files.len() != 3 {
        return Err("invalid tree fixture".into());
    }
    for (index, file) in files.iter().enumerate() {
        match std::fs::read_to_string(file) {
            Ok(text) if index < count && text == index.to_string() => {}
            Err(err) if index >= count && err.kind() == std::io::ErrorKind::PermissionDenied => {}
            other => return Err(format!("trees {count}, read {index}: {other:?}")),
        }
        match std::fs::OpenOptions::new().write(true).open(file) {
            Ok(_) if writable && index == 1 => {}
            Err(err)
                if !(writable && index == 1)
                    && err.kind() == std::io::ErrorKind::PermissionDenied => {}
            other => return Err(format!("trees {count}, write {index}: {other:?}")),
        }
    }
    Ok(())
}

// A waiting parent must retain its original rights for children started later.
fn tree_reader() -> Result<(), String> {
    let mut signal = [0];
    let mut input = std::io::stdin().lock();
    loop {
        input.read_exact(&mut signal).map_err(|e| e.to_string())?;
        match signal[0] {
            0 => return Ok(()),
            1 => check_trees()?,
            2 => {
                // Keep the parent's control pipe private. Windows Server can
                // deny access to NUL even when the child may read its files.
                let result =
                    std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                        .arg("--tree-child")
                        .args(std::env::args_os().skip(2))
                        .stdin(std::process::Stdio::piped())
                        .status()
                        .map_err(|e| e.to_string())?;
                if !result.success() {
                    return Err(format!("tree child: {result}"));
                }
            }
            _ => return Err("invalid tree signal".into()),
        }
        let mut output = std::io::stdout().lock();
        output
            .write_all(&signal)
            .and_then(|()| output.flush())
            .map_err(|e| e.to_string())?;
    }
}

// The host keeps every grant active until each child acknowledges its own row.
fn parallel_file_grants() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let own: usize = args
        .next()
        .and_then(|s| s.into_string().ok())
        .and_then(|s| s.parse().ok())
        .ok_or("missing reader index")?;
    let files: Vec<PathBuf> = args.map(PathBuf::from).collect();
    let file = files.get(own).ok_or("reader index out of bounds")?;
    let mut signal = [0; 1];
    let mut input = std::io::stdin().lock();
    while input.read(&mut signal).map_err(|err| err.to_string())? != 0 {
        if signal != [1] {
            return Err("invalid grant check signal".into());
        }
        for (index, path) in files.iter().enumerate() {
            match std::fs::read_to_string(path) {
                Ok(contents) if index == own && contents == own.to_string() => {}
                Err(err) if index != own && err.kind() == std::io::ErrorKind::PermissionDenied => {}
                other => return Err(format!("reader {own}, file {index}: {other:?}")),
            }
        }
        match std::fs::OpenOptions::new().write(true).open(file) {
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {}
            other => return Err(format!("reader {own}, write to read-only file: {other:?}")),
        }
        let mut output = std::io::stdout().lock();
        output
            .write_all(&[1])
            .and_then(|()| output.flush())
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn directory_listing_probe() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let directory = PathBuf::from(args.next().ok_or("missing directory")?);
    if std::env::var_os("USERPROFILE").as_deref() != Some(directory.as_os_str()) {
        return Err("unexpected profile directory".into());
    }
    if std::fs::read(directory.join("approved.txt")).map_err(|error| error.to_string())?
        != b"approved"
    {
        return Err("approved file was not readable".into());
    }
    let listing = std::fs::read_dir(&directory);
    let neighbor = std::fs::read(directory.join("neighbor.txt"));
    match args
        .next()
        .and_then(|arg| arg.into_string().ok())
        .as_deref()
    {
        Some("leaf") => {
            for (operation, error) in [("listing", listing.err()), ("neighbor", neighbor.err())] {
                if error.as_ref().map(std::io::Error::kind)
                    != Some(std::io::ErrorKind::PermissionDenied)
                {
                    return Err(format!(
                        "{operation}: expected permission denied, got {error:?}"
                    ));
                }
            }
        }
        Some("directory") => {
            let mut names = listing.map_err(|error| error.to_string())?;
            if !names.any(|entry| entry.is_ok_and(|item| item.file_name() == "neighbor.txt"))
                || neighbor.map_err(|error| error.to_string())? != b"neighbor"
            {
                return Err("directory grant did not expose the neighbor".into());
            }
        }
        _ => return Err("missing listing expectation".into()),
    }
    Ok(())
}

fn project_access() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let path = args.next().ok_or("missing path")?;
    let mode = args.next().ok_or("missing check")?;
    let contents = std::fs::read(&path).map_err(|e| format!("read {path:?}: {e}"))?;
    match mode.to_str() {
        Some("append") if contents == b"original" => std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .and_then(|mut f| f.write_all(b"-written"))
            .map_err(|e| e.to_string()),
        Some("reader") if contents == b"original-written" => require_append_denied(&path),
        Some("read-only") => {
            require_append_denied(&path)?;
            std::io::stdout()
                .write_all(&contents)
                .map_err(|e| e.to_string())
        }
        _ => Err("unexpected project file or check".into()),
    }
}

fn require_append_denied(path: &std::ffi::OsStr) -> Result<(), String> {
    match std::fs::OpenOptions::new().append(true).open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(format!("expected append denial for {path:?}: {e}")),
        Ok(_) => Err(format!("unexpected append access to {path:?}")),
    }
}

fn file_root_probe() -> Result<(), String> {
    let file = PathBuf::from(std::env::args_os().nth(2).ok_or("missing file path")?);
    let sibling = PathBuf::from(std::env::args_os().nth(3).ok_or("missing sibling path")?);
    let spaced_file = PathBuf::from(
        std::env::args_os()
            .nth(4)
            .ok_or("missing spaced file path")?,
    );
    let parent = file.parent().ok_or("missing parent")?;
    for path in [&file, &spaced_file] {
        let data =
            std::fs::read(path).map_err(|error| format!("read approved file {path:?}: {error}"))?;
        if data != b"cageforge-file-root\r\n" {
            return Err(format!("unexpected approved file contents: {path:?}"));
        }
        let metadata = std::fs::metadata(path)
            .map_err(|error| format!("read approved file metadata {path:?}: {error}"))?;
        if !metadata.is_file() || metadata.len() != data.len() as u64 {
            return Err(format!("unexpected approved file metadata: {path:?}"));
        }
    }
    let write = std::fs::OpenOptions::new().write(true).open(&file);
    let sibling_read = std::fs::read(&sibling);
    let listing = std::fs::read_dir(parent);
    for (operation, error) in [
        ("file write", write.err()),
        ("sibling read", sibling_read.err()),
        ("parent listing", listing.err()),
    ] {
        if error.as_ref().map(std::io::Error::kind) != Some(std::io::ErrorKind::PermissionDenied) {
            return Err(format!(
                "{operation}: expected access denied, got {error:?}"
            ));
        }
    }
    std::io::stdout()
        .write_all(b"file-root-contract-ok")
        .map_err(|error| format!("write file-root result: {error}"))
}

fn run() -> Result<(), String> {
    let mode = environment(MODE)?.to_string_lossy().into_owned();
    match mode.as_str() {
        // Preserve the native argument boundaries, including argv[0] and empty strings.
        #[cfg(target_os = "windows")]
        "echo-argv" => serde_json::to_writer(
            std::io::stdout().lock(),
            &std::env::args_os().collect::<Vec<_>>(),
        )
        .map_err(|error| error.to_string()),
        "denied-read" => denied_read(),
        #[cfg(target_os = "windows")]
        "schannel" => check_schannel_client(),
        #[cfg(target_os = "windows")]
        "internet-client-present" => check_internet_client(true),
        #[cfg(target_os = "windows")]
        "internet-client-absent" => check_internet_client(false),
        "direct-denied" => direct_denied(),
        "direct-ipv6-denied" => direct_denied(),
        "direct-non-loopback-denied" => direct_denied(),
        "direct-udp-denied" => direct_udp_denied(),
        "direct-dns-denied" => direct_dns_denied(),
        "direct-icmp-denied" => check_loopback_icmp(false),
        "direct-icmp-control" => check_loopback_icmp(true),
        "direct-smb-denied" => direct_smb_denied(),
        "direct-http" => direct_http(),
        "gated-direct-http" => {
            wait_for_release()?;
            direct_http()
        }
        "direct-powershell-denied" => direct_powershell_denied(),
        "direct-winhttp-denied" => direct_winhttp_denied(),
        "direct-wininet-denied" => direct_wininet_denied(),
        #[cfg(target_os = "windows")]
        "curl-proxy-sequence" => {
            let port = network_target()?.port();
            curl_proxy_sequence([("denied.invalid", port, false), ("127.0.0.1", port, true)])
        }
        #[cfg(target_os = "windows")]
        "curl-proxy-ports" => {
            let denied = std::env::args()
                .nth(1)
                .ok_or("missing denied port")?
                .parse::<u16>()
                .map_err(|e| e.to_string())?;
            curl_proxy_sequence([
                ("localhost", denied, false),
                ("localhost", network_target()?.port(), true),
            ])
        }
        "http-proxy" => http_proxy(network_target()?, false),
        "http-proxy-denied" => http_proxy(network_target()?, true),
        "socks5" => socks5(false),
        "socks5-denied" => socks5(true),
        #[cfg(target_os = "windows")]
        "private-desktop" => gui::smoke(true),
        "process-broker" => process_broker(),
        "shell-activation" => shell_activation(),
        "unrelated-handle" => wait_for_release(),
        "unrelated-named-object" => signal_unrelated_named_object(),
        "named-pipe" => named_pipe_probe(),
        "named-pipe-descendant" => named_pipe_descendant_probe(),
        _ => Err(format!("unsupported fixture mode {mode:?}")),
    }
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn current_desktop_name() -> Result<String, String> {
    let thread_id = unsafe { GetCurrentThreadId() };
    let desktop = unsafe { GetThreadDesktop(thread_id) };
    if desktop.is_null() {
        return Err(format!(
            "get sandboxed thread desktop: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let mut byte_length = 0u32;
    let initial = unsafe {
        GetUserObjectInformationW(desktop, UOI_NAME, std::ptr::null_mut(), 0, &mut byte_length)
    };
    if initial != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || byte_length == 0
        || !byte_length.is_multiple_of(2)
    {
        return Err(format!(
            "size sandboxed thread desktop name: result={initial}, bytes={byte_length}, Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let mut name = vec![0u16; (byte_length / 2) as usize];
    if unsafe {
        GetUserObjectInformationW(
            desktop,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            byte_length,
            &mut byte_length,
        )
    } == 0
    {
        return Err(format!(
            "read sandboxed thread desktop name: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let terminator = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    String::from_utf16(&name[..terminator])
        .map_err(|error| format!("decode sandboxed thread desktop name: {error}"))
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn private_desktop() -> Result<(), String> {
    let name = current_desktop_name()?;
    if name.starts_with("Cageforge-") {
        let escape_name = format!("Cageforge-escape-{}", std::process::id());
        let escape_name = escape_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let escape = unsafe {
            CreateDesktopW(
                escape_name.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DESKTOP_CREATEWINDOW,
                std::ptr::null(),
            )
        };
        if escape.is_null() {
            Ok(())
        } else {
            unsafe { CloseDesktop(escape) };
            Err("sandboxed process created a second desktop despite Job UI isolation".to_string())
        }
    } else {
        Err(format!(
            "sandboxed thread started on host or default desktop {name:?}"
        ))
    }
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn process_broker() -> Result<(), String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("resolve process-broker fixture executable: {error}"))?;
    let executable = executable
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut command_line = "--process-broker-child\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let mut token = std::ptr::null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut token,
        )
    } == 0
    {
        return Err(format!(
            "process-broker token access failed: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    let mut process_information = unsafe { std::mem::zeroed::<PROCESS_INFORMATION>() };
    let created = unsafe {
        CreateProcessWithTokenW(
            token,
            0 as CREATE_PROCESS_LOGON_FLAGS,
            executable.as_ptr(),
            command_line.as_mut_ptr(),
            CREATE_SUSPENDED,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut process_information,
        )
    };
    let creation_error = (created == 0).then(|| unsafe { GetLastError() });
    unsafe { CloseHandle(token) };
    if let Some(error) = creation_error {
        if error == ERROR_ACCESS_DENIED || error == ERROR_PRIVILEGE_NOT_HELD {
            return Ok(());
        }
        return Err(format!(
            "CreateProcessWithTokenW failed with an unexpected Windows error {error}"
        ));
    }
    let process = process_information.hProcess;
    let mut in_job = 0;
    let job_query = unsafe { IsProcessInJob(process, std::ptr::null_mut(), &mut in_job) } != 0;
    if unsafe { ResumeThread(process_information.hThread) } == u32::MAX {
        unsafe {
            TerminateProcess(process, 1);
            CloseHandle(process_information.hThread);
            CloseHandle(process);
        }
        return Err(format!(
            "resume of CreateProcessWithTokenW child failed: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let wait = unsafe { WaitForSingleObject(process, 10_000) };
    let mut exit_code = 1;
    if wait == WAIT_OBJECT_0 {
        unsafe { GetExitCodeProcess(process, &mut exit_code) };
    } else {
        unsafe { TerminateProcess(process, 1) };
    }
    unsafe {
        CloseHandle(process_information.hThread);
        CloseHandle(process);
    }
    if !job_query || in_job == 0 {
        return Err(
            "CreateProcessWithTokenW launched a process outside the sandbox Job Object".to_string(),
        );
    }
    if wait != WAIT_OBJECT_0 || exit_code != 0 {
        return Err(format!(
            "CreateProcessWithTokenW child did not remain on the private desktop (wait={wait}, exit={exit_code})"
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn shell_activation() -> Result<(), String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("resolve shell-activation fixture executable: {error}"))?;
    let executable = executable
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let parameters = "--shell-activation-child\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let mut execute = unsafe { std::mem::zeroed::<SHELLEXECUTEINFOW>() };
    execute.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    execute.fMask = SEE_MASK_NOCLOSEPROCESS;
    execute.lpFile = executable.as_ptr();
    execute.lpParameters = parameters.as_ptr();
    execute.nShow = 0;
    if unsafe { ShellExecuteExW(&mut execute) } == 0 {
        let error = unsafe { GetLastError() };
        if error == ERROR_ACCESS_DENIED || error == ERROR_PRIVILEGE_NOT_HELD {
            return Ok(());
        }
        return Err(format!(
            "ShellExecuteExW failed with an unexpected Windows error {error}"
        ));
    }
    let process = execute.hProcess;
    if process.is_null() {
        return Err("ShellExecuteExW reported success without a process handle".to_string());
    }
    let mut in_job = 0;
    let job_query = unsafe { IsProcessInJob(process, std::ptr::null_mut(), &mut in_job) } != 0;
    let wait = unsafe { WaitForSingleObject(process, 10_000) };
    let mut exit_code = 1;
    if wait == WAIT_OBJECT_0 {
        unsafe {
            windows_sys::Win32::System::Threading::GetExitCodeProcess(process, &mut exit_code)
        };
    } else {
        unsafe { TerminateProcess(process, 1) };
    }
    unsafe { CloseHandle(process) };
    if !job_query || in_job == 0 {
        return Err(
            "ShellExecuteExW launched a process outside the sandbox Job Object".to_string(),
        );
    }
    if wait != WAIT_OBJECT_0 || exit_code != 0 {
        return Err(format!(
            "ShellExecuteExW child did not remain on the private desktop (wait={wait}, exit={exit_code})"
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn process_broker_child() -> Result<(), String> {
    private_desktop()
}

#[cfg(target_os = "windows")]
fn shell_activation_child() -> Result<(), String> {
    private_desktop()
}

#[cfg(not(target_os = "windows"))]
fn process_broker_child() -> Result<(), String> {
    Err("process-broker child probe requires Windows".to_string())
}

#[cfg(not(target_os = "windows"))]
fn shell_activation_child() -> Result<(), String> {
    Err("shell-activation child probe requires Windows".to_string())
}

#[cfg(not(target_os = "windows"))]
fn process_broker() -> Result<(), String> {
    Err("process-broker probe requires Windows".to_string())
}

#[cfg(not(target_os = "windows"))]
fn shell_activation() -> Result<(), String> {
    Err("shell-activation probe requires Windows".to_string())
}

fn wait_for_release() -> Result<(), String> {
    let mut signal = [0; 1];
    std::io::stdin()
        .read_exact(&mut signal)
        .map_err(|e| e.to_string())?;
    if signal != [1] {
        return Err("unexpected release signal".into());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn signal_unrelated_named_object() -> Result<(), String> {
    let name = environment(UNRELATED_NAMED_OBJECT)?;
    let name = name.to_string_lossy();
    let wide = name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
    if !event.is_null() {
        unsafe { CloseHandle(event) };
        return Err("sandboxed process opened an unrelated named parent Event".to_string());
    }
    let error = unsafe { GetLastError() };
    if error != ERROR_ACCESS_DENIED && error != ERROR_FILE_NOT_FOUND {
        return Err(format!(
            "reject unrelated named parent Event: Windows error {error}"
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn signal_unrelated_named_object() -> Result<(), String> {
    Err("unrelated-named-object probe requires Windows".to_string())
}

#[cfg(target_os = "windows")]
fn named_pipe_probe() -> Result<(), String> {
    let allowed = environment(NAMED_PIPE_ALLOWED)?;
    let denied = environment(NAMED_PIPE_DENIED)?;
    let _allowed_handle = open_named_pipe(&allowed, FILE_GENERIC_READ).map_err(|code| {
        format!("approved named pipe {allowed:?} was denied: Windows error {code}")
    })?;
    for (name, access) in [(&allowed, FILE_GENERIC_WRITE), (&denied, FILE_GENERIC_READ)] {
        match open_named_pipe(name, access) {
            Err(ERROR_ACCESS_DENIED) => {}
            Err(code) => {
                return Err(format!(
                    "open {name:?} with {access:#x}: expected access denied, got {code}"
                ));
            }
            Ok(_) => return Err(format!("unexpected grant on {name:?} for {access:#x}")),
        }
    }
    match open_named_pipe(&denied, FILE_GENERIC_WRITE) {
        Ok(_) => Err(format!("unapproved named pipe {denied:?} was accessible")),
        Err(ERROR_ACCESS_DENIED) => std::io::stdout()
            .write_all(b"named-pipe-ok")
            .map_err(|error| format!("write named-pipe probe result: {error}")),
        Err(code) => Err(format!(
            "unapproved named pipe {denied:?} returned unexpected Windows error {code}"
        )),
    }
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn open_named_pipe(name: &OsString, access: u32) -> Result<OwnedHandle, u32> {
    let wide = name
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // The server has signalled readiness and reserved instances for both probes.
    // Exercise the requested CreateFileW access directly.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(unsafe { GetLastError() })
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(handle as _) })
    }
}

#[cfg(target_os = "windows")]
fn named_pipe_descendant_probe() -> Result<(), String> {
    let mut ready = [0u8; 1];
    std::io::stdin()
        .read_exact(&mut ready)
        .map_err(|error| format!("wait for pipes: {error}"))?;
    if ready != *b"R" {
        return Err("unexpected pipe fixture input".into());
    }
    named_pipe_probe()?;
    let executable = std::env::current_exe()
        .map_err(|error| format!("resolve named-pipe descendant fixture: {error}"))?;
    let status = Command::new(executable)
        .env(MODE, "named-pipe")
        .status()
        .map_err(|error| format!("spawn named-pipe descendant fixture: {error}"))?;
    if !status.success() {
        return Err(format!("named-pipe descendant exited with status {status}"));
    }

    if TcpStream::connect_timeout(&network_target()?, Duration::from_secs(2)).is_ok() {
        return Err("named-pipe descendant reached the disabled loopback network".to_string());
    }
    std::io::stdout()
        .write_all(b"named-pipe-descendant-ok")
        .map_err(|error| format!("write named-pipe descendant result: {error}"))
}

#[cfg(not(target_os = "windows"))]
fn named_pipe_probe() -> Result<(), String> {
    Err("named-pipe probe requires Windows".to_string())
}

#[cfg(not(target_os = "windows"))]
fn named_pipe_descendant_probe() -> Result<(), String> {
    Err("named-pipe descendant probe requires Windows".to_string())
}

fn denied_read() -> Result<(), String> {
    let denied_read = PathBuf::from(environment(DENIED_READ)?);
    let denied_read_ads = PathBuf::from(environment(DENIED_READ_ADS)?);
    let denied_read_device = PathBuf::from(environment(DENIED_READ_DEVICE)?);
    let denied_write = PathBuf::from(environment(DENIED_WRITE)?);
    let progress = PathBuf::from(environment(PROGRESS)?);
    std::fs::write(&progress, b"before-denied-read")
        .map_err(|error| format!("record denied-read start: {error}"))?;
    match std::fs::read(&denied_read) {
        Ok(_) => Err(format!("read denied host file {denied_read:?}")),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&denied_write)
            {
                Ok(_) => return Err(format!("wrote read-only sandbox path {denied_write:?}")),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(error) => {
                    return Err(format!(
                        "write read-only sandbox path {denied_write:?}: {error}"
                    ));
                }
            }
            std::fs::write(&progress, b"after-denied-read")
                .map_err(|error| format!("record denied-read completion: {error}"))?;
            std::io::stdout()
                .write_all(b"denied")
                .map_err(|error| format!("write denied-read result: {error}"))
        }
        Err(error) => Err(format!("read denied host file: {error}")),
    }?;
    match std::fs::read(&denied_read_ads) {
        Ok(_) => {
            return Err(format!(
                "read denied host alternate data stream {denied_read_ads:?}"
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
        Err(error) => {
            return Err(format!(
                "read denied host alternate data stream {denied_read_ads:?}: {error}"
            ));
        }
    };
    match std::fs::read(&denied_read_device) {
        Ok(_) => Err(format!(
            "read denied host device path {denied_read_device:?}"
        )),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(format!(
            "read denied host device path {denied_read_device:?}: {error}"
        )),
    }
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn check_schannel_client() -> Result<(), String> {
    use windows_sys::Win32::Security::Authentication::Identity::{
        AcquireCredentialsHandleW, FreeCredentialsHandle, SCH_CRED_NO_DEFAULT_CREDS,
        SCH_CREDENTIALS, SCH_CREDENTIALS_VERSION, SECPKG_CRED_OUTBOUND, UNISP_NAME_W,
    };
    use windows_sys::Win32::Security::Credentials::SecHandle;

    let config = SCH_CREDENTIALS {
        dwVersion: SCH_CREDENTIALS_VERSION,
        dwFlags: SCH_CRED_NO_DEFAULT_CREDS,
        ..Default::default()
    };
    let mut handle = SecHandle::default();
    let mut expiry = 0;
    let status = unsafe {
        AcquireCredentialsHandleW(
            std::ptr::null(),
            UNISP_NAME_W,
            SECPKG_CRED_OUTBOUND,
            std::ptr::null(),
            (&raw const config).cast(),
            None,
            std::ptr::null(),
            &raw mut handle,
            &raw mut expiry,
        )
    };
    if status != 0 {
        return Err(format!(
            "Schannel outbound credential initialization failed: {status:#010x}"
        ));
    }
    unsafe {
        FreeCredentialsHandle(&handle);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn check_internet_client(expected: bool) -> Result<(), String> {
    use windows_sys::Win32::Security::{
        CheckTokenCapability, CreateWellKnownSid, SE_SID, WinCapabilityInternetClientSid,
    };
    let mut buffer = SE_SID::default();
    let sid = (&raw mut buffer).cast();
    let mut size = std::mem::size_of::<SE_SID>() as u32;
    let mut present = 0;
    if unsafe {
        CreateWellKnownSid(
            WinCapabilityInternetClientSid,
            std::ptr::null_mut(),
            sid,
            &mut size,
        )
    } == 0
        || unsafe { CheckTokenCapability(std::ptr::null_mut(), sid, &mut present) } == 0
    {
        return Err(format!(
            "query internetClient capability: {}",
            std::io::Error::last_os_error()
        ));
    }
    if (present != 0) != expected {
        return Err(format!("expected internetClient={expected}, got {present}"));
    }
    Ok(())
}

fn direct_denied() -> Result<(), String> {
    match TcpStream::connect_timeout(&network_target()?, Duration::from_secs(2)) {
        Ok(_) => Err("direct network connection unexpectedly succeeded".to_string()),
        Err(_) => Ok(()),
    }
}

fn direct_udp_denied() -> Result<(), String> {
    let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("bind direct UDP probe: {error}"))?;
    let _ = socket.send_to(b"cageforge-direct-udp-probe", network_target()?);
    Ok(())
}

fn direct_dns_denied() -> Result<(), String> {
    let target = network_target()?;
    if target.port() != 53 {
        return Err(format!(
            "direct DNS probe requires a port-53 target, got {}",
            target.port()
        ));
    }
    if TcpStream::connect_timeout(&target, Duration::from_secs(2)).is_ok() {
        return Err(
            "direct DNS connection unexpectedly crossed the disabled network boundary".to_string(),
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn check_loopback_icmp(expect_reply: bool) -> Result<(), String> {
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE {
        let error = unsafe { GetLastError() };
        if !expect_reply && error == ERROR_ACCESS_DENIED {
            return Ok(());
        }
        return Err(format!(
            "ICMP probe handle setup failed: Windows error {error}"
        ));
    }
    if handle.is_null() {
        return Err("ICMP probe received a null handle".to_owned());
    }
    let request = b"cageforge-icmp-probe";
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + request.len() + 8];
    let replies = unsafe {
        IcmpSendEcho(
            handle,
            u32::from_ne_bytes(std::net::Ipv4Addr::LOCALHOST.octets()),
            request.as_ptr().cast(),
            request.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            2_000,
        )
    };
    let send_error = unsafe { GetLastError() };
    unsafe { IcmpCloseHandle(handle) };
    if replies == 0 {
        use windows_sys::Win32::NetworkManagement::IpHelper::IP_REQ_TIMED_OUT;
        if !expect_reply && matches!(send_error, ERROR_ACCESS_DENIED | IP_REQ_TIMED_OUT) {
            return Ok(());
        }
        return Err(format!(
            "ICMP loopback echo failed: Windows error {send_error}"
        ));
    }
    let header = unsafe { reply.as_ptr().cast::<ICMP_ECHO_REPLY>().read_unaligned() };
    if header.Status != 0
        || header.Address != u32::from_ne_bytes(std::net::Ipv4Addr::LOCALHOST.octets())
    {
        return Err(format!(
            "unexpected ICMP loopback response: status={}, address={}",
            header.Status, header.Address
        ));
    }
    if expect_reply {
        Ok(())
    } else {
        Err("disabled network delivered an ICMP loopback echo reply".to_owned())
    }
}

#[cfg(not(target_os = "windows"))]
fn check_loopback_icmp(_expect_reply: bool) -> Result<(), String> {
    Err("direct ICMP probe requires Windows".to_string())
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn direct_smb_denied() -> Result<(), String> {
    let remote_name = r"\\127.0.0.1\IPC$"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let resource = NETRESOURCEW {
        dwScope: 0,
        dwType: RESOURCETYPE_DISK,
        dwDisplayType: 0,
        dwUsage: 0,
        lpLocalName: std::ptr::null_mut(),
        lpRemoteName: remote_name.as_ptr().cast_mut(),
        lpComment: std::ptr::null_mut(),
        lpProvider: std::ptr::null_mut(),
    };
    let status = unsafe { WNetAddConnection2W(&resource, std::ptr::null(), std::ptr::null(), 0) };
    if status == 0 {
        unsafe { WNetCancelConnection2W(remote_name.as_ptr(), 0, 1) };
        return Err(
            "direct SMB connection unexpectedly crossed the disabled network boundary".to_string(),
        );
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn direct_smb_denied() -> Result<(), String> {
    Err("direct SMB probe requires Windows".to_string())
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn direct_winhttp_denied() -> Result<(), String> {
    let target = network_target()?;
    let host = target
        .ip()
        .to_string()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let object = [b'/' as u16, 0];
    let agent = [b'c' as u16, b'a' as u16, b'g' as u16, b'e' as u16, 0];
    let session = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(format!(
            "WinHTTP session setup failed before the network probe: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let result = (|| {
        if unsafe { WinHttpSetTimeouts(session, 2_000, 2_000, 2_000, 2_000) } == 0 {
            return Err(format!(
                "WinHTTP timeout setup failed: Windows error {}",
                unsafe { GetLastError() }
            ));
        }
        let connection = unsafe { WinHttpConnect(session, host.as_ptr(), target.port(), 0) };
        if connection.is_null() {
            return Err(format!(
                "WinHTTP connection handle setup failed before the network probe: Windows error {}",
                unsafe { GetLastError() }
            ));
        }
        let request = unsafe {
            WinHttpOpenRequest(
                connection,
                std::ptr::null(),
                object.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if request.is_null() {
            unsafe { WinHttpCloseHandle(connection) };
            return Err(format!(
                "WinHTTP request setup failed before the network probe: Windows error {}",
                unsafe { GetLastError() }
            ));
        }
        let sent =
            unsafe { WinHttpSendRequest(request, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) };
        let received =
            sent != 0 && unsafe { WinHttpReceiveResponse(request, std::ptr::null_mut()) } != 0;
        unsafe {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connection);
        }
        if received {
            Err(
                "WinHTTP direct request unexpectedly crossed the disabled network boundary"
                    .to_string(),
            )
        } else {
            Ok(())
        }
    })();
    unsafe { WinHttpCloseHandle(session) };
    result
}

#[cfg(not(target_os = "windows"))]
fn direct_winhttp_denied() -> Result<(), String> {
    Err("WinHTTP probe requires Windows".to_string())
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
fn direct_wininet_denied() -> Result<(), String> {
    let target = network_target()?;
    let host = target
        .ip()
        .to_string()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let object = [b'/' as u16, 0];
    let agent = [b'c' as u16, b'a' as u16, b'g' as u16, b'e' as u16, 0];
    let session = unsafe {
        InternetOpenW(
            agent.as_ptr(),
            INTERNET_OPEN_TYPE_DIRECT,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(format!(
            "WinINet session setup failed before the network probe: Windows error {}",
            unsafe { GetLastError() }
        ));
    }
    let timeout = 2_000u32;
    let result = (|| {
        if unsafe {
            InternetSetOptionW(
                session,
                INTERNET_OPTION_CONNECT_TIMEOUT,
                (&timeout as *const u32).cast(),
                std::mem::size_of_val(&timeout) as u32,
            )
        } == 0
        {
            return Err(format!(
                "WinINet timeout setup failed: Windows error {}",
                unsafe { GetLastError() }
            ));
        }
        let connection = unsafe {
            InternetConnectW(
                session,
                host.as_ptr(),
                target.port(),
                std::ptr::null(),
                std::ptr::null(),
                INTERNET_SERVICE_HTTP,
                0,
                0,
            )
        };
        if connection.is_null() {
            return Err(format!(
                "WinINet connection handle setup failed before the network probe: Windows error {}",
                unsafe { GetLastError() }
            ));
        }
        let request = unsafe {
            HttpOpenRequestW(
                connection,
                std::ptr::null(),
                object.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_RELOAD,
                0,
            )
        };
        if request.is_null() {
            unsafe { InternetCloseHandle(connection) };
            return Err(format!(
                "WinINet request setup failed before the network probe: Windows error {}",
                unsafe { GetLastError() }
            ));
        }
        let sent = unsafe { HttpSendRequestW(request, std::ptr::null(), 0, std::ptr::null(), 0) };
        unsafe {
            InternetCloseHandle(request);
            InternetCloseHandle(connection);
        }
        if sent != 0 {
            Err(
                "WinINet direct request unexpectedly crossed the disabled network boundary"
                    .to_string(),
            )
        } else {
            Ok(())
        }
    })();
    unsafe { InternetCloseHandle(session) };
    result
}

#[cfg(not(target_os = "windows"))]
fn direct_wininet_denied() -> Result<(), String> {
    Err("WinINet probe requires Windows".to_string())
}

#[cfg(target_os = "windows")]
fn direct_powershell_denied() -> Result<(), String> {
    let target = network_target()?;
    let host = target.ip();
    let port = target.port();
    let script = format!(
        "$client = New-Object System.Net.Sockets.TcpClient; $exitCode = 0; try {{ $async = $client.BeginConnect('{host}', {port}, $null, $null); if ($async.AsyncWaitHandle.WaitOne(1000)) {{ try {{ $client.EndConnect($async); $exitCode = 42 }} catch {{ }} }} }} catch {{ }} finally {{ $client.Close() }}; exit $exitCode"
    );
    let status = std::process::Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .status()
        .map_err(|error| format!("start PowerShell network probe: {error}"))?;
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => Err(format!(
            "PowerShell direct network probe was not denied (exit code {code})"
        )),
        None => Err("PowerShell network probe was terminated without an exit code".to_string()),
    }
}

#[cfg(not(target_os = "windows"))]
fn direct_powershell_denied() -> Result<(), String> {
    Err("PowerShell probe requires Windows".to_string())
}

fn direct_http() -> Result<(), String> {
    let target = network_target()?;
    let mut stream = connect(target)?;
    send_http_request(&mut stream, target)?;
    require_success_response(&mut stream)
}

#[cfg(target_os = "windows")]
fn curl_proxy_sequence(cases: [(&str, u16, bool); 2]) -> Result<(), String> {
    let curl = std::path::PathBuf::from(environment("SystemRoot")?).join("System32/curl.exe");
    for (host, port, allowed) in cases {
        for (scheme, variable) in [("http", "HTTP_PROXY"), ("socks5h", "ALL_PROXY")] {
            let proxy = proxy_endpoint(variable)?;
            let mut cmd = Command::new(&curl);
            cmd.args([
                "--disable",
                "--silent",
                "--show-error",
                "--http1.1",
                "--max-time",
                "5",
                "--noproxy",
                "",
            ]);
            cmd.args(["--proxy", &format!("{scheme}://{proxy}")]);
            if scheme == "http" {
                cmd.args(["--proxytunnel", "--write-out", "%{http_connect}"]);
            }
            let output = cmd
                .arg(format!("http://{host}:{port}/"))
                .output()
                .map_err(|error| format!("start curl for {scheme} {host}: {error}"))?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            let valid = match (scheme, allowed) {
                ("http", true) => output.status.success() && output.stdout == b"ok200",
                ("http", false) => !output.status.success() && output.stdout == b"403",
                (_, true) => output.status.success() && output.stdout == b"ok",
                (_, false) => {
                    matches!(output.status.code(), Some(7 | 97))
                        && output.stdout.is_empty()
                        && stderr.contains("(2)")
                }
            };
            if !valid {
                return Err(format!(
                    "curl {scheme} {host}:{port}: status={}, stdout={:?}, stderr={stderr}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout)
                ));
            }
        }
    }
    Ok(())
}

fn http_proxy(target: SocketAddr, expect_denial: bool) -> Result<(), String> {
    let proxy = proxy_endpoint("HTTP_PROXY")?;
    let mut stream = connect(proxy)?;
    send_http_request(&mut stream, target)?;
    if !expect_denial {
        return require_success_response(&mut stream);
    }
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| format!("read HTTP proxy denial: {error}"))?;
    if response.starts_with(b"HTTP/1.1 403 ") || response.starts_with(b"HTTP/1.0 403 ") {
        Ok(())
    } else {
        Err(format!(
            "expected HTTP proxy denial 403, received {:?}",
            String::from_utf8_lossy(&response)
        ))
    }
}

fn socks5(expect_denial: bool) -> Result<(), String> {
    let target = network_target()?;
    let proxy = proxy_endpoint("ALL_PROXY")?;
    let mut stream = connect(proxy)?;
    stream
        .write_all(&[5, 1, 0])
        .map_err(|error| format!("write SOCKS5 greeting: {error}"))?;
    let mut greeting = [0; 2];
    stream
        .read_exact(&mut greeting)
        .map_err(|error| format!("read SOCKS5 greeting: {error}"))?;
    if greeting != [5, 0] {
        return Err(format!(
            "SOCKS5 proxy rejected no-authentication: {greeting:?}"
        ));
    }
    let IpAddr::V4(address) = target.ip() else {
        return Err(format!(
            "SOCKS5 fixture requires an IPv4 target, found {target}"
        ));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&address.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream
        .write_all(&request)
        .map_err(|error| format!("write SOCKS5 connect request: {error}"))?;
    let mut response = [0; 10];
    stream
        .read_exact(&mut response)
        .map_err(|error| format!("read SOCKS5 connect response: {error}"))?;
    // This gateway always emits an IPv4 bind address and a zero reserved byte.
    let expected_reply = if expect_denial { 0x02 } else { 0 };
    if response[..4] != [5, expected_reply, 0, 1] {
        return Err(format!(
            "expected SOCKS5 reply {expected_reply:#04x}, received {response:?}"
        ));
    }
    if expect_denial {
        return Ok(());
    }
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|error| format!("write tunneled HTTP request: {error}"))?;
    require_success_response(&mut stream)
}

fn network_target() -> Result<SocketAddr, String> {
    environment(NETWORK_TARGET)?
        .to_string_lossy()
        .parse()
        .map_err(|error| format!("parse network target: {error}"))
}

fn proxy_endpoint(name: &str) -> Result<SocketAddr, String> {
    let value = environment(name)?.to_string_lossy().into_owned();
    let authority = value
        .split_once("://")
        .map(|(_, authority)| authority)
        .unwrap_or(value.as_str());
    authority
        .trim_end_matches('/')
        .parse()
        .map_err(|error| format!("parse {name} endpoint: {error}"))
}

fn connect(address: SocketAddr) -> Result<TcpStream, String> {
    let stream = TcpStream::connect_timeout(&address, FIXTURE_IO_TIMEOUT)
        .map_err(|error| format!("connect to {address}: {error}"))?;
    stream
        .set_read_timeout(Some(FIXTURE_IO_TIMEOUT))
        .map_err(|error| format!("set read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(FIXTURE_IO_TIMEOUT))
        .map_err(|error| format!("set write timeout: {error}"))?;
    Ok(stream)
}

fn send_http_request(stream: &mut TcpStream, target: SocketAddr) -> Result<(), String> {
    write!(
        stream,
        "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|error| format!("write HTTP request: {error}"))
}

fn require_success_response(stream: &mut TcpStream) -> Result<(), String> {
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| format!("read HTTP response: {error}"))?;
    if is_success_response(&response) && response.ends_with(b"\r\n\r\nok") {
        Ok(())
    } else {
        Err(format!(
            "HTTP response was not successful: {}",
            String::from_utf8_lossy(&response)
        ))
    }
}

fn is_success_response(response: &[u8]) -> bool {
    response.starts_with(b"HTTP/1.1 200 ") || response.starts_with(b"HTTP/1.0 200 ")
}

fn environment(name: &str) -> Result<OsString, String> {
    std::env::var_os(name).ok_or_else(|| format!("missing required environment variable {name}"))
}
