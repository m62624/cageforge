// SPDX-License-Identifier: Apache-2.0

//! Stateful native-endian Wayland wire decoder for the software display.
//! Omit extensions outside our negotiated subset. Reject requests for hidden
//! globals even if the client knows their names. Only wl_shm.create_pool and
//! wl_keyboard.keymap consume a descriptor, in opposite directions.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use self::Kind::{
    Buffer, Callback, Compositor, DataDevice, DataManager, Display, Keyboard, Output, Pointer,
    Pool, Popup, Positioner, Region, Registry, Seat, Shell, Shm, Subcompositor, Subsurface,
    Surface, Toplevel, XdgSurface,
};
use super::{Packet, Source, invalid, shm};

pub(super) struct Session {
    objects: HashMap<u32, Object>,
    globals: HashMap<(u32, u32), (Kind, u32)>,
    limits: shm::Limits,
    pools: HashMap<u32, Rc<shm::Pool>>,
    buffers: HashMap<u32, shm::Buffer>,
    pending: HashMap<u32, shm::Buffer>,
}

#[derive(Clone, Copy)]
struct Object {
    kind: Kind,
    version: u32,
    retired: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Display,
    Registry,
    Callback,
    Compositor,
    Surface,
    Region,
    Subcompositor,
    Subsurface,
    Shm,
    Pool,
    Buffer,
    Output,
    Seat,
    DataManager,
    DataDevice,
    Keyboard,
    Pointer,
    Shell,
    Positioner,
    XdgSurface,
    Toplevel,
    Popup,
}

struct Args<'a>(&'a [u8]);

enum Delivery {
    Hide,
    Pass,
    ReplaceLast(u32),
    Send(File),
}

const MAX_OBJECTS: usize = 4096;
const MAX_GLOBALS: usize = 256;
const SERVER_ID_START: u32 = 0xff00_0000;

impl Session {
    pub(super) fn new() -> Self {
        Self {
            objects: HashMap::from([(
                1,
                Object {
                    kind: Display,
                    version: 1,
                    retired: false,
                },
            )]),
            globals: HashMap::new(),
            limits: shm::Limits::default(),
            pools: HashMap::new(),
            buffers: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    /// None means the message or its descriptor is still incomplete. A
    /// complete but deliberately hidden message consumes bytes without output.
    pub(super) fn transfer(
        &mut self,
        source: Source,
        bytes: &[u8],
        fds: &mut VecDeque<OwnedFd>,
    ) -> io::Result<Option<(usize, Option<Packet>)>> {
        if bytes.len() < 8 {
            return Ok(None);
        }
        let mut header = Args(bytes);
        let id = header.word()?;
        let flags = header.word()?;
        let len = (flags >> 16) as usize;
        let op = flags as u16;
        if len < 8 || !len.is_multiple_of(4) {
            return Err(invalid("invalid Wayland message length"));
        }
        let Some(frame) = bytes.get(..len) else {
            return Ok(None);
        };
        let obj = *self
            .objects
            .get(&id)
            .ok_or_else(|| invalid("unknown Wayland object"))?;
        let carries_fd = matches!(
            (source, obj.kind, op),
            (Source::Client, Shm, 0) | (Source::Server, Keyboard, 0)
        );
        if obj.retired && (source == Source::Client || carries_fd) {
            return Err(invalid("retired Wayland object"));
        }
        if carries_fd && fds.is_empty() {
            return Ok(None);
        }
        let mut args = Args(&frame[8..]);
        let delivery = match source {
            Source::Client => self.request(id, obj, op, &mut args, fds)?,
            Source::Server => self.event(id, obj, op, &mut args, fds)?,
        };
        if !args.0.is_empty() {
            return Err(invalid("extra Wayland arguments"));
        }
        let packet = match delivery {
            Delivery::Hide => None,
            Delivery::Pass => Some(Packet::new(frame.to_vec(), None)),
            Delivery::ReplaceLast(value) => {
                let mut bytes = frame.to_vec();
                bytes[len - 4..].copy_from_slice(&value.to_ne_bytes());
                Some(Packet::new(bytes, None))
            }
            Delivery::Send(file) => Some(Packet::new(frame.to_vec(), Some(file))),
        };
        Ok(Some((len, packet)))
    }

    fn add(&mut self, id: u32, kind: Kind, version: u32) -> io::Result<()> {
        if !(2..SERVER_ID_START).contains(&id)
            || self.objects.len() >= MAX_OBJECTS
            || self.objects.contains_key(&id)
            || version == 0
        {
            return Err(invalid("invalid Wayland object creation"));
        }
        self.objects.insert(
            id,
            Object {
                kind,
                version,
                retired: false,
            },
        );
        Ok(())
    }

    fn check(&self, id: u32, kind: Kind, nullable: bool) -> io::Result<()> {
        if (id == 0 && nullable)
            || self
                .objects
                .get(&id)
                .is_some_and(|obj| obj.kind == kind && !obj.retired)
        {
            Ok(())
        } else {
            Err(invalid("invalid Wayland object argument"))
        }
    }

    fn retire(&mut self, id: u32) -> io::Result<()> {
        // Keep the ID reserved for in-flight events until delete_id.
        let obj = self
            .objects
            .get_mut(&id)
            .ok_or_else(|| invalid("missing Wayland object"))?;
        obj.retired = true;
        self.pending.remove(&id);
        self.buffers.remove(&id);
        self.pools.remove(&id);
        Ok(())
    }

    fn request(
        &mut self,
        id: u32,
        object: Object,
        op: u16,
        args: &mut Args<'_>,
        fds: &mut VecDeque<OwnedFd>,
    ) -> io::Result<Delivery> {
        let v = object.version;
        match (object.kind, op) {
            (Display, 0) | (Surface, 3) => self.add(args.word()?, Callback, 1)?,
            (Display, 1) => self.add(args.word()?, Registry, 1)?,
            (Registry, 0) => {
                let name = args.word()?;
                let (kind, max) = *self
                    .globals
                    .get(&(id, name))
                    .ok_or_else(|| invalid("unadvertised Wayland global"))?;
                let declared = global(args.string()?);
                let version = args.word()?;
                if !declared.is_some_and(|(actual, _)| actual == kind) || version > max {
                    return Err(invalid("Wayland global type or version mismatch"));
                }
                self.add(args.word()?, kind, version)?;
            }
            (Compositor, 0) => self.add(args.word()?, Surface, v)?,
            (Compositor, 1) => self.add(args.word()?, Region, v)?,
            (Shm, 0) => {
                let child = args.word()?;
                self.add(child, Pool, v)?;
                let (pool, file) = self.limits.create(take_file(fds)?, args.word()?)?;
                self.pools.insert(child, pool);
                return Ok(Delivery::Send(file));
            }
            (Shm, 1) if v >= 2 => self.retire(id)?,
            (Pool, 0) => {
                let child = args.word()?;
                self.add(child, Buffer, 1)?;
                let pool = self
                    .pools
                    .get(&id)
                    .ok_or_else(|| invalid("missing Wayland pool"))?;
                let buffer = shm::Buffer::new(
                    pool,
                    args.word()?,
                    args.word()?,
                    args.word()?,
                    args.word()?,
                    args.word()?,
                )?;
                self.buffers.insert(child, buffer);
            }
            (Pool, 1) => self.retire(id)?,
            (Pool, 2) => {
                let pool = self
                    .pools
                    .get(&id)
                    .ok_or_else(|| invalid("missing Wayland pool"))?;
                self.limits.grow(pool, args.word()?)?;
            }
            (
                Buffer | Surface | Region | Subcompositor | Subsurface | Shell | Positioner
                | XdgSurface | Toplevel | Popup,
                0,
            ) => self.retire(id)?,
            (Surface, 1) => {
                let buffer = args.word()?;
                self.check(buffer, Buffer, true)?;
                if buffer == 0 {
                    self.pending.remove(&id);
                } else {
                    let data = self
                        .buffers
                        .get(&buffer)
                        .ok_or_else(|| invalid("missing Wayland buffer"))?;
                    self.pending.insert(id, data.clone());
                }
                args.skip(2)?;
            }
            (Surface, 2) | (Region, 1 | 2) => args.skip(4)?,
            (Surface, 4 | 5) => self.check(args.word()?, Region, true)?,
            (Surface, 6) => {
                if let Some(data) = self.pending.remove(&id) {
                    data.commit()?;
                }
            }
            (Surface, 7) if v >= 2 => args.skip(1)?,
            (Surface, 8) if v >= 3 => args.skip(1)?,
            (Surface, 9) if v >= 4 => args.skip(4)?,
            (Surface, 10) if v >= 5 => args.skip(2)?,
            (Subcompositor, 1) => {
                self.add(args.word()?, Subsurface, 1)?;
                self.check(args.word()?, Surface, false)?;
                self.check(args.word()?, Surface, false)?;
            }
            (Subsurface, 1) => args.skip(2)?,
            (Subsurface, 2 | 3) => self.check(args.word()?, Surface, false)?,
            (Subsurface, 4 | 5) => {}
            // GTK 3 only binds its keyboard when a data device exists. Let it
            // acquire and release the empty device. Never accept data sources,
            // selections, offers, drag events or transfers.
            (DataManager, 1) => {
                self.add(args.word()?, DataDevice, v)?;
                self.check(args.word()?, Seat, false)?;
            }
            (DataDevice, 2) if v >= 2 => self.retire(id)?,
            (Seat, 0) => self.add(args.word()?, Pointer, v)?,
            (Seat, 1) => self.add(args.word()?, Keyboard, v)?,
            (Seat, 3) if v >= 5 => self.retire(id)?,
            (Keyboard | Output, 0) | (Pointer, 1) if v >= 3 => self.retire(id)?,
            (Pointer, 0) => {
                args.skip(1)?;
                self.check(args.word()?, Surface, true)?;
                args.skip(2)?;
            }
            (Shell, 1) => self.add(args.word()?, Positioner, v)?,
            (Shell, 2) => {
                self.add(args.word()?, XdgSurface, v)?;
                self.check(args.word()?, Surface, false)?;
            }
            (Shell, 3) | (Positioner, 3..=5) | (XdgSurface, 4) => args.skip(1)?,
            (Positioner, 1 | 6) | (Toplevel, 7 | 8) => args.skip(2)?,
            (Positioner, 2) | (XdgSurface, 3) => args.skip(4)?,
            (Positioner, 7) if v >= 3 => {}
            (Positioner, 8) if v >= 3 => args.skip(2)?,
            (Positioner, 9) if v >= 3 => args.skip(1)?,
            (XdgSurface, 1) => self.add(args.word()?, Toplevel, v)?,
            (XdgSurface, 2) => {
                self.add(args.word()?, Popup, v)?;
                self.check(args.word()?, XdgSurface, true)?;
                self.check(args.word()?, Positioner, false)?;
            }
            (Toplevel, 1) => self.check(args.word()?, Toplevel, true)?,
            (Toplevel, 2 | 3) => {
                args.string()?;
            }
            (Toplevel, 4..=6) | (Popup, 1) => {
                self.check(args.word()?, Seat, false)?;
                args.skip(match op {
                    4 => 3,
                    6 => 2,
                    _ => 1,
                })?;
            }
            (Toplevel, 9 | 10 | 12 | 13) => {}
            (Toplevel, 11) => self.check(args.word()?, Output, true)?,
            (Popup, 2) if v >= 3 => {
                self.check(args.word()?, Positioner, false)?;
                args.skip(1)?;
            }
            _ => return Err(invalid("unsupported Wayland request")),
        }
        Ok(Delivery::Pass)
    }

    fn event(
        &mut self,
        id: u32,
        object: Object,
        op: u16,
        args: &mut Args<'_>,
        fds: &mut VecDeque<OwnedFd>,
    ) -> io::Result<Delivery> {
        let v = object.version;
        match (object.kind, op) {
            (Display, 0) => return Err(invalid("private Wayland server reported an error")),
            (Display, 1) => {
                let deleted = args.word()?;
                if !self.objects.get(&deleted).is_some_and(|obj| obj.retired) {
                    return Err(invalid("unexpected Wayland deletion"));
                }
                self.objects.remove(&deleted);
            }
            (Registry, 0) => {
                let name = args.word()?;
                let declared = global(args.string()?);
                let version = args.word()?;
                let Some((kind, max)) = declared else {
                    return Ok(Delivery::Hide);
                };
                let allowed = version.min(max);
                if allowed == 0
                    || self.globals.len() >= MAX_GLOBALS
                    || self.globals.insert((id, name), (kind, allowed)).is_some()
                {
                    return Err(invalid("invalid Wayland advertisement"));
                }
                return Ok(Delivery::ReplaceLast(allowed));
            }
            (Registry, 1) => {
                if self.globals.remove(&(id, args.word()?)).is_none() {
                    return Ok(Delivery::Hide);
                }
            }
            (Shm, 0) => {
                if !matches!(args.word()?, 0 | 1) {
                    return Ok(Delivery::Hide);
                }
            }
            (Callback, 0) => {
                args.skip(1)?;
                self.retire(id)?;
            }
            (Buffer, 0) => {}
            (Surface, 0 | 1) => self.check(args.word()?, Output, false)?,
            (Surface, 2 | 3) if v >= 6 => args.skip(1)?,
            (DataDevice, 5) if args.word()? == 0 => {}
            (Seat, 0) => return Ok(Delivery::ReplaceLast(args.word()? & 3)),
            (Seat, 1) if v >= 2 => {
                args.string()?;
            }
            (Keyboard, 0) => {
                let file = shm::keymap(take_file(fds)?, args.word()?, args.word()?)?;
                return Ok(Delivery::Send(file));
            }
            (Keyboard, 1) => {
                args.skip(1)?;
                self.check(args.word()?, Surface, false)?;
                args.array()?;
            }
            (Pointer, 0) => {
                args.skip(1)?;
                self.check(args.word()?, Surface, false)?;
                args.skip(2)?;
            }
            (Pointer, 2 | 4) => args.skip(3)?,
            (Pointer, 3) | (Keyboard, 3) | (Popup, 0) => args.skip(4)?,
            (Pointer, 5) if v >= 5 => {}
            (Pointer, 6) if v >= 5 => args.skip(1)?,
            (Pointer, 7 | 8) if v >= 5 => args.skip(2)?,
            (Pointer, 9) if v >= 8 => args.skip(2)?,
            (Pointer, 10) if v >= 9 => args.skip(2)?,
            (Keyboard, 2) | (Pointer, 1) => {
                args.skip(1)?;
                let surface = args.word()?;
                // A leave can cross wl_surface.destroy on the opposite stream.
                // Only suppress a known, retired surface before delete_id.
                if self
                    .objects
                    .get(&surface)
                    .is_some_and(|o| o.kind == Surface && o.retired)
                {
                    return Ok(Delivery::Hide);
                }
                self.check(surface, Surface, false)?;
            }
            (Keyboard, 4) => args.skip(5)?,
            (Keyboard, 5) if v >= 4 => args.skip(2)?,
            (Output, 0) => {
                args.skip(5)?;
                args.string()?;
                args.string()?;
                args.skip(1)?;
            }
            (Output, 1) => args.skip(4)?,
            (Output, 2) if v >= 2 => {}
            (Output, 3) if v >= 2 => args.skip(1)?,
            (Output, 4 | 5) if v >= 4 => {
                args.string()?;
            }
            (Shell, 0) | (XdgSurface, 0) => args.skip(1)?,
            (Toplevel, 0) => {
                args.skip(2)?;
                args.array()?;
            }
            (Toplevel | Popup, 1) => {}
            (Toplevel, 2) if v >= 4 => args.skip(2)?,
            (Toplevel, 3) if v >= 5 => args.array()?,
            (Popup, 2) if v >= 3 => args.skip(1)?,
            _ => return Err(invalid("unsupported Wayland event")),
        }
        Ok(Delivery::Pass)
    }
}

impl<'a> Args<'a> {
    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let (chunk, rest) = self
            .0
            .split_at_checked(count)
            .ok_or_else(|| invalid("short Wayland argument"))?;
        self.0 = rest;
        Ok(chunk)
    }

    fn word(&mut self) -> io::Result<u32> {
        Ok(u32::from_ne_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| invalid("short Wayland word"))?,
        ))
    }

    fn skip(&mut self, words: usize) -> io::Result<()> {
        self.take(words * 4).map(|_| ())
    }

    fn array(&mut self) -> io::Result<()> {
        let size = self.word()? as usize;
        if !size.is_multiple_of(4) {
            return Err(invalid("invalid Wayland word array"));
        }
        self.take(size).map(|_| ())
    }

    fn string(&mut self) -> io::Result<&'a str> {
        let size = self.word()? as usize;
        let value = self
            .take(size)?
            .strip_suffix(&[0])
            .ok_or_else(|| invalid("unterminated Wayland string"))?;
        self.take((4 - size % 4) % 4)?;
        if value.contains(&0) {
            return Err(invalid("interior NUL in Wayland string"));
        }
        std::str::from_utf8(value).map_err(|_| invalid("invalid Wayland text"))
    }
}

fn global(name: &str) -> Option<(Kind, u32)> {
    Some(match name {
        "wl_compositor" => (Compositor, 6),
        "wl_subcompositor" => (Subcompositor, 1),
        "wl_shm" => (Shm, 2),
        "wl_data_device_manager" => (DataManager, 3),
        "wl_seat" => (Seat, 9),
        "wl_output" => (Output, 4),
        "xdg_wm_base" => (Shell, 6),
        _ => return None,
    })
}

fn take_file(fds: &mut VecDeque<OwnedFd>) -> io::Result<File> {
    fds.pop_front()
        .map(File::from)
        .ok_or_else(|| invalid("missing Wayland descriptor"))
}
