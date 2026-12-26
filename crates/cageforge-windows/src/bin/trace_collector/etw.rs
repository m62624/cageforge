// SPDX-License-Identifier: Apache-2.0

//! Pair Kernel-File create and completion records by IRP within the active session.
use std::collections::HashMap;
use std::io;
use std::mem::{offset_of, size_of};
use std::ptr;
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};

use cageforge_backend_api::WindowsFileOpen;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
    ProcessTrace, StartTraceW, TRACE_LEVEL_VERBOSE, TdhGetProperty, TdhGetPropertySize,
    WNODE_FLAG_TRACED_GUID,
};
use windows_sys::core::{GUID, PCWSTR, w};

use super::authority::Scope;

const PROVIDER: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const MAX_PENDING: usize = 8192;

struct Consumer {
    scopes: Scopes,
    drives: Vec<(String, char)>,
    pending: HashMap<u64, (Weak<Scope>, WindowsFileOpen)>,
}

pub(super) type Scopes = Arc<Mutex<Vec<Weak<Scope>>>>;

pub(super) struct Session {
    handle: CONTROLTRACE_HANDLE,
    worker: Option<JoinHandle<()>>,
}

#[repr(C)]
struct Properties {
    trace: EVENT_TRACE_PROPERTIES,
    name: [u16; 256],
}

impl Consumer {
    fn open(&mut self, event: &EVENT_RECORD) {
        let Some(key) = key(event) else { return };
        if let Some((old, _)) = self.pending.remove(&key)
            && let Some(s) = old.upgrade()
        {
            s.drop_event();
        }
        let scopes = match self.scopes.lock() {
            Ok(v) => v.clone(),
            Err(_) => return,
        };
        let pid = event.EventHeader.ProcessId;
        let mut matches = scopes
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|s| s.includes(pid, event.EventHeader.TimeStamp as u64));
        let Some(scope) = matches.next() else { return };
        if matches.next().is_some() {
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.pending.retain(|_, (s, _)| s.strong_count() != 0);
        }
        if self.pending.len() >= MAX_PENDING {
            scope.drop_event();
            return;
        }
        let Some(path) = path(event) else {
            scope.drop_event();
            return;
        };
        self.pending.insert(
            key,
            (
                Arc::downgrade(&scope),
                WindowsFileOpen {
                    pid,
                    path: display_path(path, &self.drives),
                    ntstatus: 0,
                },
            ),
        );
    }

    fn complete(&mut self, event: &EVENT_RECORD) {
        let Some((scope, mut open)) = key(event).and_then(|k| self.pending.remove(&k)) else {
            return;
        };
        let Some(scope) = scope.upgrade() else { return };
        let mut code = [0; 4];
        if !property(event, w!("Status"), &mut code) {
            scope.drop_event();
            return;
        }
        open.ntstatus = u32::from_le_bytes(code);
        if scope.events.try_send(open).is_err() {
            scope.drop_event();
        }
    }
}

impl Session {
    pub(super) fn start(name: &str, scopes: Scopes) -> io::Result<Self> {
        let mut name = super::wide(name);
        let mut props = Properties::new();
        let mut handle = CONTROLTRACE_HANDLE::default();
        check(unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut props.trace) })?;
        let mut session = Self {
            handle,
            worker: None,
        };
        check(unsafe {
            EnableTraceEx2(
                handle,
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_VERBOSE as u8,
                0xc0,
                0,
                3000,
                ptr::null(),
            )
        })?;
        let mut state = Box::new(Consumer {
            scopes,
            drives: drive_devices(),
            pending: HashMap::new(),
        });
        let mut file = EVENT_TRACE_LOGFILEW {
            LoggerName: name.as_mut_ptr(),
            ..Default::default()
        };
        file.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        file.Anonymous2.EventRecordCallback = Some(record);
        file.Context = (&raw mut *state).cast();
        let reader = unsafe { OpenTraceW(&mut file) };
        if reader.Value == u64::MAX {
            return Err(io::Error::last_os_error());
        }
        let worker = thread::Builder::new()
            .name("kernel-file-consumer".into())
            .spawn(move || {
                let _state = state;
                let _name = name;
                unsafe {
                    ProcessTrace(&reader, 1, ptr::null(), ptr::null());
                    CloseTrace(reader);
                }
            });
        match worker {
            Ok(thread) => session.worker = Some(thread),
            Err(e) => {
                unsafe {
                    CloseTrace(reader);
                }
                return Err(e);
            }
        }
        Ok(session)
    }

    pub(super) fn flush(&self) {
        unsafe {
            ControlTraceW(
                self.handle,
                ptr::null(),
                &mut Properties::new().trace,
                EVENT_TRACE_CONTROL_FLUSH,
            );
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            ControlTraceW(
                self.handle,
                ptr::null(),
                &mut Properties::new().trace,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        if let Some(thread) = self.worker.take() {
            let _ = thread.join();
        }
    }
}

impl Properties {
    fn new() -> Self {
        let mut p = Self {
            trace: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 256],
        };
        p.trace.Wnode.BufferSize = size_of::<Self>() as u32;
        p.trace.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.trace.Wnode.ClientContext = 2;
        p.trace.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p.trace.BufferSize = 64;
        p.trace.MinimumBuffers = 8;
        p.trace.MaximumBuffers = 64;
        p.trace.FlushTimer = 1;
        p.trace.LoggerNameOffset = offset_of!(Self, name) as u32;
        p
    }
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

unsafe extern "system" fn record(raw: *mut EVENT_RECORD) {
    if raw.is_null() {
        return;
    }
    let event = unsafe { &*raw };
    let guid = event.EventHeader.ProviderId;
    if (guid.data1, guid.data2, guid.data3, guid.data4)
        != (
            PROVIDER.data1,
            PROVIDER.data2,
            PROVIDER.data3,
            PROVIDER.data4,
        )
        || event.UserContext.is_null()
    {
        return;
    }
    let state = unsafe { &mut *event.UserContext.cast::<Consumer>() };
    match event.EventHeader.EventDescriptor.Id {
        12 => state.open(event),
        24 if !state.pending.is_empty() => state.complete(event),
        _ => {}
    }
}

fn property(event: &EVENT_RECORD, name: PCWSTR, buf: &mut [u8]) -> bool {
    let field = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name as usize as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    unsafe {
        TdhGetProperty(
            event,
            0,
            ptr::null(),
            1,
            &field,
            buf.len() as u32,
            buf.as_mut_ptr(),
        ) == 0
    }
}

fn key(event: &EVENT_RECORD) -> Option<u64> {
    let mut data = [0; 8];
    property(event, w!("Irp"), &mut data)
        .then(|| u64::from_le_bytes(data))
        .filter(|n| *n != 0)
}

fn path(event: &EVENT_RECORD) -> Option<String> {
    let field = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: w!("FileName") as usize as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut n = 0;
    if unsafe { TdhGetPropertySize(event, 0, ptr::null(), 1, &field, &mut n) } != 0
        || !(2..=65536).contains(&n)
        || n % 2 != 0
    {
        return None;
    }
    let mut buf = vec![0u16; n as usize / 2];
    if unsafe { TdhGetProperty(event, 0, ptr::null(), 1, &field, n, buf.as_mut_ptr().cast()) } != 0
    {
        return None;
    }
    let end = buf.iter().position(|&v| v == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..end]).ok()
}

// Resolve system drive aliases once per session. Keep the original name when the
// service has no exact mapping, including volumes mounted only in the user session.
fn drive_devices() -> Vec<(String, char)> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut drives = Vec::new();
    let mut target = vec![0u16; 32768];
    for letter in 'A'..='Z' {
        let drive = [letter as u16, b':' as u16, 0];
        let n = unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), target.len() as u32) }
            as usize;
        if let Some(end) = target[..n].iter().position(|&unit| unit == 0)
            && let Ok(device) = String::from_utf16(&target[..end])
            && !device.is_empty()
        {
            drives.push((device, letter));
        }
    }
    drives.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));
    drives
}

fn display_path(path: String, drives: &[(String, char)]) -> String {
    for (device, letter) in drives {
        if let Some((prefix, tail)) = path.split_at_checked(device.len())
            && prefix.eq_ignore_ascii_case(device)
            && (tail.is_empty() || tail.starts_with('\\'))
        {
            return if tail.is_empty() {
                format!("{letter}:\\")
            } else {
                format!("{letter}:{tail}")
            };
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::display_path;

    #[test]
    fn drive_letters_cover_only_the_exact_device_or_its_descendants() {
        let drives = vec![(r"\Device\HarddiskVolume1".into(), 'C')];
        for (input, expected) in [
            (r"\Device\HarddiskVolume1", r"C:\"),
            (
                r"\device\harddiskvolume1\tool\settings.toml",
                r"C:\tool\settings.toml",
            ),
            (
                r"\Device\HarddiskVolume10\other",
                r"\Device\HarddiskVolume10\other",
            ),
            (r"\Device\Mup\server\share", r"\Device\Mup\server\share"),
        ] {
            assert_eq!(display_path(input.into(), &drives), expected);
        }
    }
}
