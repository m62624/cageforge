// SPDX-License-Identifier: Apache-2.0

//! One service owns the Wayland state of a single command tree. The
//! relay supplies filtered clients on one socket pair each. No listener,
//! host session, hardware buffers or host display names are needed.

mod keyboard;
mod seat;
mod surfaces;

use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use wayland_protocols::xdg::shell::server::xdg_wm_base::XdgWmBase;
use wayland_server::protocol::{
    wl_buffer::WlBuffer,
    wl_callback::WlCallback,
    wl_compositor::WlCompositor,
    wl_data_device::WlDataDevice,
    wl_data_device_manager::WlDataDeviceManager,
    wl_keyboard::WlKeyboard,
    wl_output::{self, WlOutput},
    wl_pointer::WlPointer,
    wl_region::WlRegion,
    wl_seat::{self, WlSeat},
    wl_shm::{self, WlShm},
};
use wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, New, Resource,
};

use self::seat::Seat;
use self::surfaces::{Image, Surface};
use super::channel;
use super::relay::{Protocol, service};
use super::wire::{self, DisplayEvent, InputEvent};

struct Compositor {
    surfaces: Vec<Surface>,
    seat: Seat,
    display: UnixStream,
    error: Option<io::Error>,
    started: Instant,
    refresh: Instant,
    callbacks: Vec<WlCallback>,
    next_id: u32,
    serial: u32,
}

const MAX_CLIENTS: usize = 32;
const READY: u8 = 0x11;

impl Compositor {
    fn serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }

    fn millis(&self) -> u32 {
        self.started.elapsed().as_millis() as u32
    }

    // Pace wl_surface.frame callbacks at the advertised refresh rate.
    // A static window with no pending callbacks sleeps indefinitely.
    fn refresh_wait(&self) -> i32 {
        if self.callbacks.is_empty() {
            return -1;
        }
        let wait = self.refresh.saturating_duration_since(Instant::now());
        wait.as_nanos().div_ceil(1_000_000) as i32
    }

    fn refresh(&mut self) {
        if !self.callbacks.is_empty() && Instant::now() >= self.refresh {
            let time = self.millis();
            for cb in self.callbacks.drain(..) {
                if cb.is_alive() {
                    cb.done(time);
                }
            }
            self.refresh = Instant::now() + Duration::from_nanos(1_000_000_000 / 60);
        }
    }

    fn send(&mut self, event: DisplayEvent) {
        if self.error.is_none() {
            self.error = wire::write_display(&self.display, &event).err();
        }
    }
}

macro_rules! global {
    ($ty:ty, $bound:ident, $body:block) => {
        impl GlobalDispatch<$ty, ()> for Compositor {
            fn bind(
                _: &mut Self,
                _: &DisplayHandle,
                _: &Client,
                resource: New<$ty>,
                _: &(),
                init: &mut DataInit<'_, Self>,
            ) {
                let $bound = init.init(resource, ());
                $body
            }
        }
    };
}

global!(WlCompositor, _object, {});
global!(XdgWmBase, _object, {});
global!(WlDataDeviceManager, _object, {});
global!(WlSeat, seat, {
    if seat.version() >= 2 {
        seat.name("Cageforge".into());
    }
    seat.capabilities(wl_seat::Capability::Keyboard | wl_seat::Capability::Pointer);
});
global!(WlShm, memory, {
    memory.format(wl_shm::Format::Argb8888);
    memory.format(wl_shm::Format::Xrgb8888);
});
global!(WlOutput, output, {
    output.geometry(
        0,
        0,
        340,
        190,
        wl_output::Subpixel::Unknown,
        "Cageforge".into(),
        "Private".into(),
        wl_output::Transform::Normal,
    );
    output.mode(
        wl_output::Mode::Current | wl_output::Mode::Preferred,
        1280,
        720,
        60_000,
    );
    if output.version() >= 4 {
        output.name("CF-1".into());
    }
    if output.version() >= 2 {
        output.scale(1);
        output.done();
    }
});

// All constructors require explicit dispatch. These objects contain only
// leaf requests already restricted by the relay (such as release).
macro_rules! leaf {
    ($ty:ty, $data:ty) => {
        impl Dispatch<$ty, $data> for Compositor {
            fn request(
                _: &mut Self,
                _: &Client,
                _: &$ty,
                _: <$ty as Resource>::Request,
                _: &$data,
                _: &DisplayHandle,
                _: &mut DataInit<'_, Self>,
            ) {
            }
        }
    };
}

leaf!(WlBuffer, Image);
leaf!(WlCallback, ());
leaf!(WlRegion, ());
leaf!(WlDataDevice, ());
leaf!(WlKeyboard, ());
leaf!(WlPointer, ());
leaf!(WlOutput, ());

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid private Wayland state")
}

pub(super) fn wayland(incoming: UnixStream, display: UnixStream) -> io::Result<()> {
    service::serve(
        incoming,
        Protocol::Wayland,
        READY,
        move |worker| run(worker, display),
        |control| {
            let (relay, filtered) = UnixStream::pair()?;
            channel::send(control, Protocol::Wayland, filtered)?;
            Ok(relay)
        },
    )
}

fn run(mut incoming: UnixStream, display: UnixStream) -> io::Result<()> {
    let mut server = Display::<Compositor>::new().map_err(io::Error::other)?;
    let mut handle = server.handle();
    handle.create_global::<Compositor, WlCompositor, _>(4, ());
    handle.create_global::<Compositor, WlShm, _>(1, ());
    handle.create_global::<Compositor, WlOutput, _>(4, ());
    handle.create_global::<Compositor, WlSeat, _>(7, ());
    handle.create_global::<Compositor, XdgWmBase, _>(3, ());
    handle.create_global::<Compositor, WlDataDeviceManager, _>(3, ());
    let mut state = Compositor {
        surfaces: Vec::new(),
        seat: Seat::new()?,
        display,
        error: None,
        started: Instant::now(),
        refresh: Instant::now(),
        callbacks: Vec::new(),
        next_id: 1,
        serial: 0,
    };
    incoming.set_nonblocking(true)?;
    state.display.set_nonblocking(true)?;
    let fd = state.display.as_raw_fd();
    if !wait([fd], 5000)?[0] || wire::read_input(&state.display)? != InputEvent::Ready {
        return Err(invalid());
    }
    incoming.write_all(&[READY])?;
    let channels = [incoming.as_raw_fd(), fd, server.as_fd().as_raw_fd()];
    loop {
        let [new_client, input, request] = wait(channels, state.refresh_wait())?;
        if new_client {
            match channel::receive(&incoming) {
                Ok(Some((Protocol::Wayland, socket))) => {
                    let mut count = 0;
                    handle.backend_handle().with_all_clients(|_| count += 1);
                    if count >= MAX_CLIENTS {
                        return Err(invalid());
                    }
                    socket.set_nonblocking(true)?;
                    handle.insert_client(socket, Arc::new(()))?;
                }
                Ok(Some(_)) => return Err(invalid()),
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if input {
            match wire::read_input(&state.display)? {
                InputEvent::Ready => return Err(invalid()),
                InputEvent::Stop => return Ok(()),
                event => state.input(event),
            }
        }
        if request {
            server.dispatch_clients(&mut state)?;
            state.seat.prune();
        }
        if let Some(error) = state.error.take() {
            return Err(error);
        }
        state.refresh();
        server.flush_clients()?;
    }
    wire::write_display(&state.display, &DisplayEvent::Finished)
}

#[allow(unsafe_code)]
fn wait<const N: usize>(fds: [i32; N], millis: i32) -> io::Result<[bool; N]> {
    let mut events = fds.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        // SAFETY: events owns exactly N native pollfd entries with live descriptors.
        if unsafe { libc::poll(events.as_mut_ptr(), N as _, millis) } >= 0 {
            return Ok(events.map(|fd| fd.revents != 0));
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DisplayEvent, InputEvent, Protocol, READY, channel, wayland, wire};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::Duration;

    #[test]
    #[ignore = "native GUI suite needs libxkbcommon and system XKB rules"]
    fn clients_with_identical_object_ids_have_independent_callbacks() {
        let (mut command, incoming) = UnixStream::pair().unwrap();
        let (viewer, display) = UnixStream::pair().unwrap();
        let timeout = Some(Duration::from_secs(5));
        command.set_read_timeout(timeout).unwrap();
        viewer.set_read_timeout(timeout).unwrap();
        let server = thread::spawn(move || wayland(incoming, display));
        wire::write_input(&viewer, &InputEvent::Ready).unwrap();
        let mut ready = [0];
        command.read_exact(&mut ready).unwrap();
        assert_eq!(ready, [READY]);

        let mut clients = vec![];
        for _ in 0..2 {
            let (mut client, resource) = UnixStream::pair().unwrap();
            channel::send(&command, Protocol::Wayland, resource).unwrap();
            client.set_read_timeout(timeout).unwrap();
            // wl_display.sync(new wl_callback@2)
            for word in [1u32, 12 << 16, 2] {
                client.write_all(&word.to_ne_bytes()).unwrap();
            }
            clients.push(client);
        }
        for mut client in clients {
            let mut reply = [0; 12];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(&reply[..4], &2u32.to_ne_bytes());
            assert_eq!(&reply[4..8], &(12u32 << 16).to_ne_bytes());
        }
        drop(command);
        assert_eq!(wire::read_display(&viewer).unwrap(), DisplayEvent::Finished);
        server.join().unwrap().unwrap();
    }
}
