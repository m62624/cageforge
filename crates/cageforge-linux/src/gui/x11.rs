// SPDX-License-Identifier: Apache-2.0

//! Capture individual windows of one private software X server. Composite
//! keeps a separate pixmap even for windows obscured by another client.
//! All clients of this command tree share one X11 trust domain.

mod input;
mod launch;
mod stream;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use x11rb::NONE;
use x11rb::connection::Connection;
use x11rb::errors::ReplyError;
use x11rb::protocol::composite::{ConnectionExt as _, Redirect};
use x11rb::protocol::damage::{ConnectionExt as _, ReportLevel};
use x11rb::protocol::xproto::{
    Atom, ChangeWindowAttributesAux, ConnectionExt as _, EventMask, ImageFormat, ImageOrder,
    MapState, VisualClass, Window, WindowClass,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::protocol::{ErrorKind, Event};
use x11rb::rust_connection::RustConnection;

use super::relay::socket;
use super::wire::{DisplayEvent, InputEvent, frame_bytes, read_input, write_display};
use input::Seat;
pub(super) use launch::serve;
use stream::PrivateStream;

struct Controller {
    x: RustConnection<PrivateStream>,
    root: Window,
    display: UnixStream,
    surfaces: BTreeMap<Window, Surface>,
    next_id: u32,
    seat: Seat,
    protocols: Atom,
    delete: Atom,
}

struct Surface {
    id: u32,
    damage: u32,
    dirty: bool,
    bytes: usize,
}

const MAX_SURFACES: usize = 8;
const MAX_PIXELS_BYTES: usize = 64 * 1024 * 1024;
const FIRST_SURFACE: u32 = 0x8000_0001;
const EVENT_BATCH: usize = 64;
const READY: u8 = 0x12;

impl Controller {
    fn new(server: UnixStream, auth: [u8; 16], display: UnixStream) -> io::Result<Self> {
        let x = RustConnection::connect_to_stream_with_auth_info(
            PrivateStream(server),
            0,
            b"MIT-MAGIC-COOKIE-1".to_vec(),
            auth.to_vec(),
        )
        .map_err(|_| invalid("private X11 handshake failed"))?;
        let setup = x.setup();
        let screen = setup
            .roots
            .first()
            .ok_or_else(|| invalid("missing X11 screen"))?;
        if setup.roots.len() != 1
            || setup.image_byte_order != ImageOrder::LSB_FIRST
            || screen.root_depth != 24
        {
            return Err(invalid("unsupported X11 screen format"));
        }
        let root = screen.root;
        let composite = x
            .composite_query_version(0, 4)
            .map_err(io::Error::other)?
            .reply()
            .map_err(io::Error::other)?;
        if composite.major_version == 0 && composite.minor_version < 2 {
            return Err(invalid("private X11 server needs per-window capture"));
        }
        x.damage_query_version(1, 1)
            .map_err(io::Error::other)?
            .reply()
            .map_err(io::Error::other)?;
        x.xtest_get_version(2, 2)
            .map_err(io::Error::other)?
            .reply()
            .map_err(io::Error::other)?;
        for ext in [b"MIT-SHM".as_slice(), b"DRI3", b"GLX"] {
            if x.query_extension(ext)
                .map_err(io::Error::other)?
                .reply()
                .map_err(io::Error::other)?
                .present
            {
                return Err(invalid("unsupported X11 extension enabled"));
            }
        }
        let atom = |name: &[u8]| -> io::Result<Atom> {
            Ok(x.intern_atom(false, name)
                .map_err(io::Error::other)?
                .reply()
                .map_err(io::Error::other)?
                .atom)
        };
        let protocols = atom(b"WM_PROTOCOLS")?;
        let delete = atom(b"WM_DELETE_WINDOW")?;
        x.change_window_attributes(
            root,
            &ChangeWindowAttributesAux::new().event_mask(EventMask::SUBSTRUCTURE_NOTIFY),
        )
        .map_err(io::Error::other)?
        .check()
        .map_err(io::Error::other)?;
        x.composite_redirect_subwindows(root, Redirect::AUTOMATIC)
            .map_err(io::Error::other)?
            .check()
            .map_err(io::Error::other)?;
        display.set_nonblocking(false)?;
        display.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut controller = Self {
            x,
            root,
            display,
            surfaces: BTreeMap::new(),
            next_id: FIRST_SURFACE,
            seat: Seat::default(),
            protocols,
            delete,
        };
        let tree = controller
            .x
            .query_tree(root)
            .map_err(io::Error::other)?
            .reply()
            .map_err(io::Error::other)?;
        for window in tree.children {
            controller.map(window)?;
        }
        Ok(controller)
    }

    fn map(&mut self, window: Window) -> io::Result<()> {
        if self.surfaces.contains_key(&window) {
            return Ok(());
        }
        let Some(attrs) = live(
            self.x
                .get_window_attributes(window)
                .map_err(io::Error::other)?
                .reply(),
        )?
        else {
            return Ok(());
        };
        if attrs.class != WindowClass::INPUT_OUTPUT || attrs.map_state != MapState::VIEWABLE {
            return Ok(());
        }
        if self.surfaces.len() >= MAX_SURFACES {
            return Err(invalid("too many X11 windows"));
        }
        let setup = self.x.setup();
        let compatible = setup.roots[0].allowed_depths.iter().any(|d| {
            matches!(d.depth, 24 | 32)
                && setup
                    .pixmap_formats
                    .iter()
                    .any(|f| f.depth == d.depth && f.bits_per_pixel == 32 && f.scanline_pad == 32)
                && d.visuals.iter().any(|v| {
                    v.visual_id == attrs.visual
                        && v.class == VisualClass::TRUE_COLOR
                        && v.red_mask == 0xff0000
                        && v.green_mask == 0xff00
                        && v.blue_mask == 0xff
                })
        });
        if !compatible {
            return Err(invalid("unsupported X11 visual"));
        }
        let damage = self.x.generate_id().map_err(io::Error::other)?;
        if live(
            self.x
                .damage_create(damage, window, ReportLevel::NON_EMPTY)
                .map_err(io::Error::other)?
                .check(),
        )?
        .is_none()
        {
            return Ok(());
        }
        // Never expose a recycled XID to a viewer with queued input.
        let id = self.next_id;
        self.next_id = id
            .checked_add(1)
            .ok_or_else(|| invalid("X11 surface ids exhausted"))?;
        self.surfaces.insert(
            window,
            Surface {
                id,
                damage,
                dirty: true,
                bytes: 0,
            },
        );
        Ok(())
    }

    fn unmap(&mut self, window: Window) -> io::Result<()> {
        if let Some(surface) = self.surfaces.remove(&window) {
            self.seat.reset(&self.x, window)?;
            live(
                self.x
                    .damage_destroy(surface.damage)
                    .map_err(io::Error::other)?
                    .check(),
            )?;
            if surface.bytes > 0 {
                write_display(&self.display, &DisplayEvent::Gone(surface.id))?;
            }
        }
        Ok(())
    }

    fn event(&mut self, event: Event) -> io::Result<()> {
        // Clients cannot synthesize trusted lifecycle events with SendEvent.
        if event.sent_event() {
            return Ok(());
        }
        match event {
            Event::MapNotify(e) if e.event == self.root => self.map(e.window)?,
            Event::UnmapNotify(e) if e.event == self.root => self.unmap(e.window)?,
            Event::DestroyNotify(e) if e.event == self.root => self.unmap(e.window)?,
            Event::ReparentNotify(e) if e.event == self.root => {
                if e.parent == self.root {
                    self.map(e.window)?;
                } else {
                    self.unmap(e.window)?;
                }
            }
            Event::DamageNotify(e) => {
                if let Some(slot) = self.surfaces.get_mut(&e.drawable)
                    && slot.damage == e.damage
                {
                    slot.dirty = true;
                }
            }
            Event::ConfigureNotify(e) if e.event == self.root => {
                if let Some(slot) = self.surfaces.get_mut(&e.window) {
                    slot.dirty = true;
                }
            }
            Event::Error(_) => return Err(invalid("private X11 protocol failure")),
            _ => {}
        }
        Ok(())
    }

    fn render(&mut self) -> io::Result<()> {
        let mut total = self
            .surfaces
            .values()
            .map(|surface| surface.bytes)
            .sum::<usize>();
        for (&window, surface) in &mut self.surfaces {
            if !std::mem::take(&mut surface.dirty) {
                continue;
            }
            if live(
                self.x
                    .damage_subtract(surface.damage, NONE, NONE)
                    .map_err(io::Error::other)?
                    .check(),
            )?
            .is_none()
            {
                continue;
            }
            let pixmap = self.x.generate_id().map_err(io::Error::other)?;
            if live(
                self.x
                    .composite_name_window_pixmap(window, pixmap)
                    .map_err(io::Error::other)?
                    .check(),
            )?
            .is_none()
            {
                continue;
            }
            // The named pixmap remains stable during resize and unmap.
            let geom = self
                .x
                .get_geometry(pixmap)
                .map_err(io::Error::other)?
                .reply()
                .map_err(io::Error::other)?;
            let width = u32::from(geom.width);
            let height = u32::from(geom.height);
            let bytes = frame_bytes(width, height)?;
            total = total - surface.bytes + bytes;
            if total > MAX_PIXELS_BYTES || !matches!(geom.depth, 24 | 32) {
                return Err(invalid("private X11 frame limit exceeded"));
            }
            let reply = self
                .x
                .get_image(
                    ImageFormat::Z_PIXMAP,
                    pixmap,
                    0,
                    0,
                    geom.width,
                    geom.height,
                    0x00ff_ffff,
                )
                .map_err(io::Error::other)?
                .reply()
                .map_err(io::Error::other)?;
            self.x
                .free_pixmap(pixmap)
                .map_err(io::Error::other)?
                .check()
                .map_err(io::Error::other)?;
            if reply.data.len() != bytes || reply.depth != geom.depth {
                return Err(invalid("invalid X11 frame"));
            }
            let mut pixels = reply.data;
            for pixel in pixels.as_chunks_mut::<4>().0 {
                pixel[3] = 0;
            }
            write_display(
                &self.display,
                &DisplayEvent::Frame {
                    surface: surface.id,
                    width,
                    height,
                    pixels,
                },
            )?;
            surface.bytes = bytes;
        }
        Ok(())
    }

    fn drive(&mut self, mut control: UnixStream) -> io::Result<()> {
        self.display
            .set_read_timeout(Some(Duration::from_secs(5)))?;
        if read_input(&self.display)? != InputEvent::Ready {
            return Err(invalid("private X11 viewer unavailable"));
        }
        control.write_all(&[READY])?;
        loop {
            let mut again = self.surfaces.values().any(|surface| surface.dirty);
            for _ in 0..EVENT_BATCH {
                let Some(event) = self.x.poll_for_event().map_err(io::Error::other)? else {
                    break;
                };
                self.event(event)?;
                again = true;
            }
            self.render()?;
            self.x.flush().map_err(io::Error::other)?;
            // Replies can queue more X events inside the connection. Perform a
            // nonblocking turn after work, then sleep indefinitely when idle.
            let mut watch = [
                self.x.stream().0.as_raw_fd(),
                self.display.as_raw_fd(),
                control.as_raw_fd(),
            ]
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            match socket::poll(&mut watch, if again { 0 } else { -1 }) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            }
            if watch[2].revents != 0 {
                if socket::receive(&control, &mut [0])?.0 == 0 {
                    return write_display(&self.display, &DisplayEvent::Finished);
                }
                return Err(invalid("unexpected private X11 control message"));
            }
            if watch[1].revents != 0 {
                let event = read_input(&self.display)?;
                if event == InputEvent::Stop {
                    return Ok(());
                }
                self.input(event)?;
            }
            if watch[0].revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP) != 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

// A window may have disappeared before a synchronous request reaches the
// server. Do not turn a normal close or unmap into a failure of all windows.
fn live<T>(reply: Result<T, ReplyError>) -> io::Result<Option<T>> {
    match reply {
        Ok(v) => Ok(Some(v)),
        Err(ReplyError::X11Error(error))
            if matches!(
                error.error_kind,
                ErrorKind::Window
                    | ErrorKind::Drawable
                    | ErrorKind::Match
                    | ErrorKind::DamageBadDamage
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(io::Error::other(error)),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn run(
    server: UnixStream,
    auth: [u8; 16],
    display: UnixStream,
    control: UnixStream,
) -> io::Result<()> {
    Controller::new(server, auth, display)?.drive(control)
}

#[cfg(test)]
mod tests;
