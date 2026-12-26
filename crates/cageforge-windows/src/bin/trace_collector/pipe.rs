// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use cageforge_backend_api::WindowsFileOpen;
use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_NOWAIT, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PeekNamedPipe,
};

use super::{
    Local,
    authority::{self, Scope},
    etw::{Scopes, Session},
    wide,
};

pub(super) struct Endpoint {
    name: Vec<u16>,
    acl: Local,
}

pub(super) struct Client {
    file: File,
    request: [u8; 24],
    read: usize,
    started: Instant,
    scope: Option<(Arc<Scope>, mpsc::Receiver<WindowsFileOpen>)>,
    out: Vec<u8>,
    offset: usize,
    drain: Option<Instant>,
    ending: bool,
}

impl Endpoint {
    pub fn new(service: &str, owner: &str) -> io::Result<Self> {
        let mut sd = ptr::null_mut();
        let acl = wide(&format!(
            "D:P(A;;GA;;;LS)(A;;GA;;;BA)(A;;0x0012019b;;;{owner})"
        ));
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                acl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            name: wide(&format!(r"\\.\pipe\{service}")),
            acl: Local(sd),
        })
    }

    pub fn listen(&self, first: bool) -> io::Result<File> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.acl.0,
            bInheritHandle: 0,
        };
        let access = PIPE_ACCESS_DUPLEX
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let h = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                access,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                512,
                0,
                &sa,
            )
        };
        Ok(File::from(authority::handle(h)?))
    }
}

impl Client {
    pub fn new(file: File) -> Self {
        Self {
            file,
            request: [0; 24],
            read: 0,
            started: Instant::now(),
            scope: None,
            out: Vec::new(),
            offset: 0,
            drain: None,
            ending: false,
        }
    }

    fn available(&self) -> io::Result<usize> {
        let mut bytes = 0;
        if unsafe {
            PeekNamedPipe(
                self.file.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut bytes,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(bytes as usize)
    }

    fn send(&mut self) -> io::Result<bool> {
        if self.offset < self.out.len() {
            self.offset += self.file.write(&self.out[self.offset..])?;
        }
        if self.offset != self.out.len() {
            return Ok(false);
        }
        self.out.clear();
        self.offset = 0;
        Ok(true)
    }

    pub fn poll(
        &mut self,
        owner: &[u8],
        accounts: &[Vec<u8>; 2],
        name: &str,
        scopes: &Scopes,
        session: &mut Option<Session>,
    ) -> io::Result<bool> {
        let available = self.available()?;
        if !self.send()? {
            return Ok(self
                .drain
                .is_none_or(|t| t.elapsed() < Duration::from_secs(2)));
        }
        if self.ending {
            return Ok(false);
        }
        if self.scope.is_none() {
            if self.started.elapsed() > Duration::from_secs(4) {
                return Ok(false);
            }
            if available == 0 {
                return Ok(true);
            }
            let end = self.request.len().min(self.read + available);
            self.read += self.file.read(&mut self.request[self.read..end])?;
            if self.read != self.request.len() {
                return Ok(true);
            }
            let (tx, rx) = mpsc::sync_channel(512);
            let scope = match Scope::register(&self.file, &self.request, owner, accounts, tx) {
                Ok(s) => Arc::new(s),
                Err(_) => {
                    self.file.write_all(&[0])?;
                    return Ok(false);
                }
            };
            if session.is_none() {
                *session = Some(Session::start(name, scopes.clone())?);
            }
            scopes
                .lock()
                .map_err(|_| io::ErrorKind::Other)?
                .push(Arc::downgrade(&scope));
            self.scope = Some((scope, rx));
            self.file.write_all(&[1])?;
            return Ok(true);
        }
        if available > 0 {
            let mut finish = [0];
            self.file.read_exact(&mut finish)?;
            if finish != *b"F" || self.drain.is_some() {
                return Ok(false);
            }
            if let Some(session) = session {
                session.flush();
            }
            self.drain = Some(Instant::now());
        }
        let Some((scope, rx)) = &self.scope else {
            return Ok(false);
        };
        let dropped = scope.lost.swap(0, Ordering::Relaxed);
        if dropped != 0 {
            self.out.extend_from_slice(&u32::MAX.to_le_bytes());
            self.out.extend_from_slice(&dropped.to_le_bytes());
        }
        for _ in 0..64 {
            let Ok(open) = rx.try_recv() else { break };
            let encoded = serde_json::to_vec(&open)?;
            self.out
                .extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            self.out.extend_from_slice(&encoded);
            if self.out.len() >= 65536 {
                break;
            }
        }
        if self.out.is_empty()
            && self
                .drain
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(400))
        {
            self.out.extend_from_slice(&0u32.to_le_bytes());
            self.ending = true;
        }
        Ok(true)
    }
}

pub(super) fn connected(file: &File) -> io::Result<bool> {
    if unsafe { ConnectNamedPipe(file.as_raw_handle(), ptr::null_mut()) } != 0 {
        return Ok(true);
    }
    match io::Error::last_os_error().raw_os_error().map(|n| n as u32) {
        Some(ERROR_PIPE_CONNECTED) => Ok(true),
        Some(ERROR_PIPE_LISTENING) => Ok(false),
        Some(ERROR_NO_DATA) => {
            unsafe {
                DisconnectNamedPipe(file.as_raw_handle());
            }
            Ok(false)
        }
        Some(n) => Err(io::Error::from_raw_os_error(n as i32)),
        None => Err(io::ErrorKind::Other.into()),
    }
}
