// SPDX-License-Identifier: Apache-2.0

//! Preserve MXC's actual redirected standard handles across the extra Temp
//! process. Command normally duplicates them, which can break applications
//! that start their own process tree. This adapter is built by rustc alone.

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::ptr::{null, null_mut};

const STARTF_USESTDHANDLES: u32 = 0x100;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x80000;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x20002;
const HANDLE_FLAG_INHERIT: u32 = 1;
const FILE_TYPE_CHAR: u32 = 2;
const FILE_TYPE_PIPE: u32 = 3;

/// Borrowed for the lifetime of this single-threaded adapter. Never close
/// these or change their inheritance flags.
pub(super) struct Streams([RawHandle; 3]);

// STARTUPINFOEXW contains STARTUPINFOW followed by one attribute-list pointer.
// Keep the ABI checked for both 64-bit Windows targets.
#[repr(C)]
struct StartupInfoEx {
    size: u32,
    names: [*mut u16; 3],
    geometry: [u32; 7],
    flags: u32,
    show: u16,
    reserved_size: u16,
    reserved: *mut u8,
    stdio: [RawHandle; 3],
    attributes: *mut c_void,
}

#[repr(C)]
struct ProcessInfo {
    process: RawHandle,
    thread: RawHandle,
    process_id: u32,
    thread_id: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<StartupInfoEx>() == 112);
    assert!(std::mem::offset_of!(StartupInfoEx, stdio) == 80);
    assert!(std::mem::offset_of!(StartupInfoEx, attributes) == 104);
    assert!(size_of::<ProcessInfo>() == 24);
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(id: u32) -> RawHandle;
    fn GetFileType(handle: RawHandle) -> u32;
    fn GetConsoleMode(handle: RawHandle, mode: *mut u32) -> i32;
    fn GetHandleInformation(handle: RawHandle, flags: *mut u32) -> i32;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        bytes: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        key: usize,
        value: *mut c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        image: *const u16,
        command: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit: i32,
        flags: u32,
        environment: *mut c_void,
        cwd: *const u16,
        startup: *mut StartupInfoEx,
        info: *mut ProcessInfo,
    ) -> i32;
    fn GetExitCodeProcess(process: RawHandle, code: *mut u32) -> i32;
    fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;
}

pub(super) fn redirected(program: &OsStr) -> Option<Streams> {
    // Leave executable search, extensions and nonstandard programs to Command.
    let path = Path::new(program);
    if !path.is_absolute()
        || !path.extension()?.eq_ignore_ascii_case("exe")
        || program.as_encoded_bytes().contains(&b'"')
    {
        return None;
    }
    // SAFETY: GetStdHandle returns borrowed process handles. These queries
    // only inspect the streams, without reading input or setting console mode.
    unsafe {
        let input = GetStdHandle(-10_i32 as u32);
        let output = GetStdHandle(-11_i32 as u32);
        let error = GetStdHandle(-12_i32 as u32);
        (GetFileType(input) == FILE_TYPE_CHAR
            && GetConsoleMode(input, &mut 0) == 0
            && GetFileType(output) == FILE_TYPE_PIPE
            && GetFileType(error) == FILE_TYPE_PIPE)
            .then_some(Streams([input, output, error]))
    }
}

impl Streams {
    fn handles(&self) -> io::Result<&[RawHandle]> {
        let [_, output, error] = self.0;
        let handles = &self.0[..if output == error { 2 } else { 3 }];
        for &handle in handles {
            let mut flags = 0;
            // SAFETY: The handle is borrowed. Windows validates it and writes
            // flags only to the supplied DWORD.
            if unsafe { GetHandleInformation(handle, &mut flags) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if flags & HANDLE_FLAG_INHERIT == 0 {
                return Err(io::Error::other("Standard handle is not inheritable"));
            }
        }
        Ok(handles)
    }

    pub(super) fn run(
        &self,
        program: &OsStr,
        args: impl Iterator<Item = OsString>,
        cmd_tail: Option<&OsStr>,
    ) -> io::Result<ExitStatus> {
        let handles = self.handles()?;
        let image: Vec<u16> = program.encode_wide().chain([0]).collect();
        let mut line = command_line(program, args, cmd_tail);
        let mut bytes = 0;
        // SAFETY: The first call requests the storage size. The pointer-aligned
        // allocation and the handle slice outlive the initialized list. No early
        // return between initialization and deletion, even if creation fails.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes);
            if bytes == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
            let list = storage.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(list, 1, 0, &mut bytes) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut startup: StartupInfoEx = std::mem::zeroed();
            startup.size = size_of::<StartupInfoEx>() as u32;
            startup.flags = STARTF_USESTDHANDLES;
            startup.stdio = self.0;
            startup.attributes = list;
            let mut info: ProcessInfo = std::mem::zeroed();
            let created = UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast_mut().cast(),
                size_of_val(handles),
                null_mut(),
                null_mut(),
            ) != 0
                && CreateProcessW(
                    image.as_ptr(),
                    line.as_mut_ptr(),
                    null_mut(),
                    null_mut(),
                    1,
                    EXTENDED_STARTUPINFO_PRESENT,
                    null_mut(),
                    null(),
                    &mut startup,
                    &mut info,
                ) != 0;
            let result = if created {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            };
            DeleteProcThreadAttributeList(list);
            result?;

            // SAFETY: A successful CreateProcessW transfers both handles to
            // this process. Keep only the process open through the wait.
            let _process = OwnedHandle::from_raw_handle(info.process);
            drop(OwnedHandle::from_raw_handle(info.thread));
            let mut code = 0;
            if WaitForSingleObject(info.process, u32::MAX) != 0
                || GetExitCodeProcess(info.process, &mut code) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(ExitStatus::from_raw(code))
        }
    }
}

// Match Command's raw Windows spelling. Always quote argv[0]. Quote a regular
// argument only for spaces, tabs or an empty value. Each run of backslashes
// before a literal quote must be doubled, plus one to escape the quote itself.
fn command_line(
    program: &OsStr,
    args: impl Iterator<Item = OsString>,
    cmd_tail: Option<&OsStr>,
) -> Vec<u16> {
    const SLASH: u16 = b'\\' as u16;
    const QUOTE: u16 = b'"' as u16;
    let mut line = vec![QUOTE];
    line.extend(program.encode_wide());
    line.push(QUOTE);
    if let Some(tail) = cmd_tail {
        line.push(b' ' as u16);
        line.extend(tail.encode_wide());
        line.push(0);
        return line;
    }
    for arg in args {
        line.push(b' ' as u16);
        let quoted = arg.is_empty()
            || arg
                .as_encoded_bytes()
                .iter()
                .any(|b| matches!(b, b' ' | b'\t'));
        if quoted {
            line.push(QUOTE);
        }
        let mut pending = 0;
        for unit in arg.encode_wide() {
            if unit == SLASH {
                pending += 1;
                continue;
            }
            let count = if unit == QUOTE {
                2 * pending + 1
            } else {
                pending
            };
            line.extend(std::iter::repeat_n(SLASH, count));
            pending = 0;
            line.push(unit);
        }
        if quoted {
            line.extend(std::iter::repeat_n(SLASH, 2 * pending));
            line.push(QUOTE);
        } else {
            line.extend(std::iter::repeat_n(SLASH, pending));
        }
    }
    line.push(0);
    line
}

// Exercise the exact standalone module built by build.rs. A CLI byte comparison
// alone cannot distinguish duplicated handles from the original ones.
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetHandleInformation(handle: RawHandle, mask: u32, flags: u32) -> i32;
        fn GetFileSizeEx(handle: RawHandle, size: *mut i64) -> i32;
    }

    fn inheritable(file: &impl AsRawHandle) -> RawHandle {
        let handle = file.as_raw_handle();
        // SAFETY: This test owns each object for the entire child lifetime.
        assert_ne!(
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) },
            0
        );
        handle
    }

    #[test]
    fn reject_non_inheritable_streams() {
        let file = File::open("NUL").unwrap();
        let streams = Streams([file.as_raw_handle(); 3]);
        assert!(streams.handles().is_err());
        assert!(redirected(OsStr::new("relative.exe")).is_none());
    }

    #[test]
    fn inherit_only_standard_handles() {
        // The same test binary runs on both sides of CreateProcessW. Pass
        // current handle values as a test filter, never as launch authority.
        let exe = std::env::current_exe().unwrap();
        if let Some(expected) =
            std::env::args().find_map(|s| s.strip_prefix("--skip=handles:").map(str::to_owned))
        {
            let streams = redirected(exe.as_os_str()).unwrap();
            let (wanted, extra) = expected.split_once(';').unwrap();
            assert_eq!(format!("{:?}", streams.0), wanted);
            let mut size = 0;
            // SAFETY: The child only queries this value. A reused slot for a
            // different kind of handle is not evidence of file inheritance.
            let raw = extra.parse::<usize>().unwrap() as RawHandle;
            let is_file = unsafe { GetFileSizeEx(raw, &mut size) } != 0;
            assert!(!is_file || size != exe.metadata().unwrap().len() as i64);
            std::io::stderr().write_all(b"child-output").unwrap();
            return;
        }
        let input = File::open("NUL").unwrap();
        let (mut read, write) = std::io::pipe().unwrap();
        let unrelated = File::open(&exe).unwrap();
        let extra = inheritable(&unrelated);
        let output = inheritable(&write);
        let streams = Streams([inheritable(&input), output, output]);
        assert_eq!(streams.handles().unwrap().len(), 2);
        let args = [
            OsString::from("--exact"),
            OsString::from("inherited::tests::inherit_only_standard_handles"),
            format!("--skip=handles:{:?};{}", streams.0, extra as usize).into(),
        ];
        let status = streams
            .run(exe.as_os_str(), args.into_iter(), None)
            .unwrap();
        drop(write);
        let mut result = String::new();
        read.read_to_string(&mut result).unwrap();
        assert!(
            status.success() && result.contains("child-output"),
            "{result}"
        );
    }
}
