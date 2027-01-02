// SPDX-License-Identifier: Apache-2.0

//! One Win32 window for the hosted paint check and the interactive WSB driver.
//! Smoke mode never requests focus. Only the WSB control and MXC accept input.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::{
    HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, WAIT_OBJECT_0, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EndPaint, GetPixel, InvalidateRect, PAINTSTRUCT, SRCCOPY, SelectObject, SetPixel, UpdateWindow,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NOTIFY_CHANGE_FILE_NAME, FindCloseChangeNotification, FindFirstChangeNotificationW,
    FindNextChangeNotification,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetDlgItemTextW, GetForegroundWindow,
    GetMessageW, MSG, PostMessageW, PostQuitMessage, RegisterClassW, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SetWindowPos, SetWindowTextW, TranslateMessage,
    WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_PAINT, WNDCLASSW, WS_BORDER, WS_CHILD,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};
use windows_sys::w;

struct Driver {
    report: PathBuf,
    nonce: String,
    private: bool,
    cancel: bool,
}

const READY: u32 = WM_APP + 1;
const CONFIRM: u32 = WM_APP + 2;
const FOCUSED: u32 = WM_APP + 3;
const INPUT_ID: i32 = 101;
const BUTTON_ID: usize = 102;

pub(super) fn smoke(private: bool) -> Result<(), String> {
    if private {
        check_private_desktop()?;
    }
    run(None, None)?;
    if !private {
        println!("painted");
    }
    Ok(())
}

pub(super) fn proxy() -> Result<(), String> {
    let mut args = std::env::args().skip(2);
    match args.next().as_deref() {
        Some("acl") => check_private_desktop()?,
        Some("mxc") => {}
        _ => return Err("expected acl or mxc".into()),
    }
    let mut target = || {
        args.next()
            .ok_or("missing proxy target")?
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid proxy target: {e}"))
    };
    run(None, Some([target()?, target()?]))
}

pub(super) fn interactive() -> Result<(), String> {
    let mut args = std::env::args_os().skip(2);
    let private = match args.next().and_then(|s| s.into_string().ok()).as_deref() {
        Some("acl") => true,
        Some("mxc" | "control") => false,
        _ => return Err("expected acl, mxc or control".into()),
    };
    let nonce = args
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or("missing nonce")?;
    if nonce.len() != 12 || !nonce.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected a 12-digit test nonce".into());
    }
    let report = PathBuf::from(args.next().ok_or("missing report directory")?);
    record(&report, "started", std::process::id().to_string())?;
    if private {
        check_private_desktop()?;
    }
    record(&report, "desktop", super::current_desktop_name()?)?;
    run(
        Some(Driver {
            report,
            nonce,
            private,
            cancel: args.next().as_deref() == Some(OsStr::new("cancel")),
        }),
        None,
    )
}

fn record(directory: &Path, name: &str, value: String) -> Result<(), String> {
    let temporary = directory.join("writing");
    fs::write(&temporary, value)
        .and_then(|()| fs::rename(temporary, directory.join(name)))
        .map_err(|e| format!("report {name}: {e}"))
}

fn check_private_desktop() -> Result<(), String> {
    super::private_desktop()?;
    let parent = super::current_desktop_name()?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let status = Command::new(exe)
        .args(["--assert-desktop", &parent])
        .status()
        .map_err(|e| format!("start desktop child: {e}"))?;
    if !status.success() {
        return Err(format!("desktop child failed with {status}"));
    }
    Ok(())
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn run(driver: Option<Driver>, proxy: Option<[SocketAddr; 2]>) -> Result<(), String> {
    let title = driver.as_ref().map_or_else(
        || String::from("Cageforge paint"),
        |d| format!("Cageforge GUI {}", d.nonce),
    );
    let window = create_window(&title)?;
    if let Some(d) = &driver {
        record(&d.report, "created", (window as usize).to_string())?;
    }
    // SAFETY: the registered window and controls belong to this thread.
    unsafe {
        // Independently of STARTUPINFO, present the window without activation.
        if SetWindowPos(
            window,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW,
        ) == 0
            || InvalidateRect(window, std::ptr::null(), 0) == 0
            || UpdateWindow(window) == 0
        {
            return Err(last_error("show and paint the fixture window"));
        }
    }
    let mut ready = false;
    let mut confirmed = false;
    let mut edit_focused = false;
    loop {
        let mut msg = MSG::default();
        // SAFETY: msg is valid on this thread until DispatchMessageW returns.
        match unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } {
            -1 => return Err(last_error("GetMessageW")),
            0 if ready && confirmed && msg.wParam == 0 => return Ok(()),
            0 => return Err("window closed before completing the paint and input checks".into()),
            _ => {}
        }
        if msg.hwnd == window && msg.message == READY && !ready {
            ready = true;
            // Exercise the same live process after WM_PAINT, outside the Win32 callback.
            if let Some([allowed, blocked]) = proxy {
                super::http_proxy(blocked, true)?;
                super::http_proxy(allowed, false)?;
            }
            if let Some(d) = &driver {
                record(&d.report, "painted", String::from("yes"))?;
                if d.private || d.cancel {
                    // Keep this exact window alive until the driver has checked it.
                    wait_for_release(&d.report)?;
                }
                if d.cancel {
                    // Closing the CLI reader must stop the workload even if
                    // it handles the broken pipe. A timeout is a test failure.
                    let _ = std::io::stdout().write_all(&[b'x'; 16 * 1024]);
                    continue;
                }
                if !d.private {
                    continue;
                }
            }
            confirmed = true;
            post_close(window)?;
        } else if msg.hwnd == window && msg.message == FOCUSED && ready {
            if !edit_focused && let Some(d) = &driver {
                record(&d.report, "focused", String::from("yes"))?;
                edit_focused = true;
            }
        } else if msg.hwnd == window && msg.message == CONFIRM && ready && !confirmed {
            let d = driver.as_ref().ok_or("unexpected GUI input")?;
            let mut text = [0u16; 32];
            // SAFETY: the input is our control and the buffer includes a terminator.
            let count = unsafe { GetDlgItemTextW(window, INPUT_ID, text.as_mut_ptr(), 32) };
            if !edit_focused
                || unsafe { GetForegroundWindow() } != window
                || String::from_utf16_lossy(&text[..count as usize]) != d.nonce
            {
                return Err("button clicked without focus or the expected input".into());
            }
            let result = wide(format!("{title} confirmed"));
            if unsafe { SetWindowTextW(window, result.as_ptr()) } == 0 {
                return Err(last_error("SetWindowTextW"));
            }
            confirmed = true;
            record(&d.report, "confirmed", String::from("yes"))?;
        } else {
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

fn create_window(title: &str) -> Result<HWND, String> {
    // SAFETY: all pointers refer to live, NUL-terminated values for the
    // duration of the calls. The window class has process lifetime.
    unsafe {
        let class = WNDCLASSW {
            lpfnWndProc: Some(events),
            hInstance: GetModuleHandleW(std::ptr::null()),
            lpszClassName: w!("CageforgeGuiFixture"),
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return Err(last_error("RegisterClassW"));
        }
        let window = CreateWindowExW(
            0,
            class.lpszClassName,
            wide(title).as_ptr(),
            WS_OVERLAPPEDWINDOW,
            32,
            32,
            380,
            180,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            class.hInstance,
            std::ptr::null(),
        );
        if window.is_null() {
            return Err(last_error("CreateWindowExW"));
        }
        for (id, name, label, x, width) in [
            (INPUT_ID as usize, w!("EDIT"), w!(""), 15, 185),
            (BUTTON_ID, w!("BUTTON"), w!("Confirm"), 210, 105),
        ] {
            let child = CreateWindowExW(
                0,
                name,
                label,
                WS_VISIBLE | WS_CHILD | WS_BORDER,
                x,
                32,
                width,
                32,
                window,
                id as _,
                class.hInstance,
                std::ptr::null(),
            );
            if child.is_null() {
                return Err(last_error("create GUI control"));
            }
        }
        Ok(window)
    }
}

unsafe extern "system" fn events(
    window: HWND,
    message: u32,
    word: WPARAM,
    data: LPARAM,
) -> LRESULT {
    // No Rust unwinding, file I/O or mutable references across a Win32 callback.
    unsafe {
        let event = match message {
            WM_PAINT if paint(window) => READY,
            WM_PAINT => {
                PostQuitMessage(1);
                return 0;
            }
            // EN_SETFOCUS from the edit control, before the driver sends text.
            WM_COMMAND if word == (0x100 << 16 | INPUT_ID as usize) => FOCUSED,
            WM_COMMAND if word == BUTTON_ID => CONFIRM,
            WM_DESTROY => {
                PostQuitMessage(0);
                return 0;
            }
            _ => return DefWindowProcW(window, message, word, data),
        };
        if PostMessageW(window, event, 0, 0) == 0 {
            PostQuitMessage(1);
        }
        0
    }
}

fn paint(window: HWND) -> bool {
    // Check the source pixel in a memory DC. A private desktop need not be
    // composited on the interactive screen. Never read pixels from that screen.
    unsafe {
        let mut paint = PAINTSTRUCT::default();
        let output = BeginPaint(window, &mut paint);
        if output.is_null() {
            return false;
        }
        let dc = CreateCompatibleDC(output);
        let bitmap = CreateCompatibleBitmap(output, 1, 1);
        let ok = if dc.is_null() || bitmap.is_null() {
            false
        } else {
            let old = SelectObject(dc, bitmap);
            let result = !old.is_null()
                && SetPixel(dc, 0, 0, 0x00ff00) == 0x00ff00
                && GetPixel(dc, 0, 0) == 0x00ff00
                && BitBlt(output, 8, 8, 1, 1, dc, 0, 0, SRCCOPY) != 0;
            SelectObject(dc, old);
            result
        };
        if !bitmap.is_null() {
            DeleteObject(bitmap);
        }
        if !dc.is_null() {
            DeleteDC(dc);
        }
        EndPaint(window, &paint) != 0 && ok
    }
}

fn post_close(window: HWND) -> Result<(), String> {
    if unsafe { PostMessageW(window, WM_CLOSE, 0, 0) } == 0 {
        return Err(last_error("PostMessageW"));
    }
    Ok(())
}

fn wait_for_release(report: &Path) -> Result<(), String> {
    // Arm the change notification first so an early release is never missed.
    let path = wide(report);
    let change =
        unsafe { FindFirstChangeNotificationW(path.as_ptr(), 0, FILE_NOTIFY_CHANGE_FILE_NAME) };
    if change == INVALID_HANDLE_VALUE {
        return Err(last_error("arm GUI acknowledgement"));
    }
    let mut released = report.join("release").exists();
    while !released {
        if unsafe { WaitForSingleObject(change, 15_000) } != WAIT_OBJECT_0
            || unsafe { FindNextChangeNotification(change) } == 0
        {
            break;
        }
        released = report.join("release").exists();
    }
    unsafe { FindCloseChangeNotification(change) };
    released
        .then_some(())
        .ok_or_else(|| "GUI observation timed out".into())
}

fn last_error(operation: &str) -> String {
    format!("{operation}: {}", std::io::Error::last_os_error())
}
