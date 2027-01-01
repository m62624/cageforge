// SPDX-License-Identifier: Apache-2.0

//! Native, explicitly selected VM check. Start our own Xvfb and verify its
//! peer PID before sending any X11 request. Never use DISPLAY or Xauthority
//! from the running desktop.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use x11rb::COPY_DEPTH_FROM_PARENT;
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    ConfigureWindowAux, ConnectionExt as _, CreateWindowAux, EventMask, WindowClass,
};
use x11rb::rust_connection::RustConnection;

use super::super::wire::{DisplayEvent, InputEvent, read_display, write_input};
use super::super::{channel, relay::Protocol};
use super::{PrivateStream, READY, launch};

#[test]
#[ignore = "requires a verified Xvfb in a disposable Linux VM"]
fn private_windows_render_and_accept_focused_input() {
    let program = PathBuf::from(
        std::env::var_os("CAGEFORGE_TEST_XVFB").expect("absolute Xvfb path in a disposable VM"),
    );
    assert!(program.is_absolute());
    let mut auth = [0; 16];
    getrandom::fill(&mut auth).unwrap();
    let (viewer, controller) = UnixStream::pair().unwrap();
    let (mut supervisor, control) = UnixStream::pair().unwrap();
    for stream in [&viewer, &supervisor] {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let worker = thread::spawn(move || launch::serve_at(control, controller, auth, &program));
    write_input(&viewer, &InputEvent::Ready).unwrap();
    let mut byte = [0];
    supervisor.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [READY]);

    let (app, endpoint) = UnixStream::pair().unwrap();
    channel::send(&supervisor, Protocol::X11, endpoint).unwrap();
    let x = RustConnection::connect_to_stream_with_auth_info(
        PrivateStream(app),
        0,
        b"MIT-MAGIC-COOKIE-1".to_vec(),
        auth.to_vec(),
    )
    .unwrap();
    let root = x.setup().roots[0].root;
    let mut windows = BTreeMap::new();
    for color in [0x123456, 0x654321] {
        let id = x.generate_id().unwrap();
        windows.insert(color, id);
        // Deliberately overlap the entire first window.
        let attributes = CreateWindowAux::new().background_pixel(color).event_mask(
            EventMask::KEY_PRESS
                | EventMask::KEY_RELEASE
                | EventMask::BUTTON_PRESS
                | EventMask::BUTTON_RELEASE
                | EventMask::POINTER_MOTION,
        );
        x.create_window(
            COPY_DEPTH_FROM_PARENT,
            id,
            root,
            0,
            0,
            40,
            30,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &attributes,
        )
        .unwrap()
        .check()
        .unwrap();
        x.map_window(id).unwrap().check().unwrap();
    }
    let mut surfaces = BTreeMap::new();
    while surfaces.len() != windows.len() {
        let DisplayEvent::Frame {
            surface,
            width,
            height,
            pixels,
        } = read_display(&viewer).unwrap()
        else {
            panic!("window disappeared before rendering")
        };
        assert_eq!((width, height), (40, 30));
        let color = u32::from_le_bytes(pixels[0..4].try_into().unwrap());
        assert!(surface >= super::FIRST_SURFACE);
        surfaces.insert(windows[&color], surface);
    }
    let selected = windows[&0x123456];
    let surface = surfaces[&selected];
    for event in [
        InputEvent::Motion {
            surface,
            x: 3,
            y: 7,
        },
        InputEvent::Button {
            surface,
            button: 0x110,
            down: true,
        },
        InputEvent::Key {
            surface,
            code: 28,
            down: true,
        },
        InputEvent::Reset(surface),
        InputEvent::Close(surface),
    ] {
        write_input(&viewer, &event).unwrap();
    }
    let mut observed = Vec::new();
    loop {
        match x.wait_for_event().unwrap() {
            Event::MotionNotify(e) if e.event == selected && (e.event_x, e.event_y) == (3, 7) => {
                observed.push("motion")
            }
            Event::ButtonPress(e) if e.event == selected && e.detail == 1 => {
                observed.push("button")
            }
            Event::KeyPress(e) if e.event == selected && e.detail == 36 => observed.push("key"),
            Event::ButtonRelease(e) if e.event == selected && e.detail == 1 => {
                observed.push("button release")
            }
            Event::KeyRelease(e) if e.event == selected && e.detail == 36 => {
                observed.push("key release")
            }
            Event::ClientMessage(e) => {
                assert_eq!(e.window, selected);
                let delete = x
                    .intern_atom(true, b"WM_DELETE_WINDOW")
                    .unwrap()
                    .reply()
                    .unwrap()
                    .atom;
                assert_eq!(e.data.as_data32()[0], delete);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(
        observed,
        ["motion", "button", "key", "button release", "key release"]
    );
    assert_eq!(x.get_input_focus().unwrap().reply().unwrap().focus, 0);
    x.configure_window(selected, &ConfigureWindowAux::new().width(56u32))
        .unwrap()
        .check()
        .unwrap();
    loop {
        if let DisplayEvent::Frame {
            surface: id,
            width: 56,
            ..
        } = read_display(&viewer).unwrap()
            && id == surface
        {
            break;
        }
    }
    for window in windows.into_values() {
        x.destroy_window(window).unwrap().check().unwrap();
    }
    let mut gone = Vec::new();
    while gone.len() < 2 {
        if let DisplayEvent::Gone(id) = read_display(&viewer).unwrap() {
            gone.push(id);
        }
    }
    for id in surfaces.values() {
        assert!(gone.contains(id));
    }
    drop(x);

    supervisor.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_display(&viewer).unwrap(), DisplayEvent::Finished);
    worker.join().unwrap().unwrap();
}
