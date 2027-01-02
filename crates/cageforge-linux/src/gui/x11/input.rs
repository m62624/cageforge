// SPDX-License-Identifier: Apache-2.0

//! Focus, button and key state belong only to this private X server.
//! The host viewer sends Linux input codes and client-relative coordinates.

use std::collections::BTreeSet;
use std::io;

use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, ClientMessageEvent, ConfigureWindowAux,
    ConnectionExt as _, EventMask, InputFocus, KEY_PRESS_EVENT, KEY_RELEASE_EVENT, StackMode,
    Window,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;
use x11rb::{CURRENT_TIME, NONE};

use super::{Controller, InputEvent, PrivateStream, invalid, live};

type Server = RustConnection<PrivateStream>;

#[derive(Default)]
pub(super) struct Seat {
    focus: Option<Window>,
    keys: BTreeSet<u8>,
    buttons: BTreeSet<u8>,
}

impl Seat {
    pub(super) fn reset(&mut self, x: &Server, window: Window) -> io::Result<()> {
        if self.focus == Some(window) {
            self.focus = None;
            for button in std::mem::take(&mut self.buttons) {
                inject(x, BUTTON_RELEASE_EVENT, button)?;
            }
            for code in std::mem::take(&mut self.keys) {
                inject(x, KEY_RELEASE_EVENT, code)?;
            }
            x.set_input_focus(InputFocus::NONE, NONE, CURRENT_TIME)
                .map_err(io::Error::other)?
                .check()
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    fn focus(&mut self, x: &Server, window: Window) -> io::Result<bool> {
        if let Some(old) = self.focus
            && old != window
        {
            self.reset(x, old)?;
        }
        if live(
            x.configure_window(
                window,
                &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE),
            )
            .map_err(io::Error::other)?
            .check(),
        )?
        .is_none()
        {
            return Ok(false);
        }
        if live(
            x.set_input_focus(InputFocus::NONE, window, CURRENT_TIME)
                .map_err(io::Error::other)?
                .check(),
        )?
        .is_none()
        {
            return Ok(false);
        }
        self.focus = Some(window);
        Ok(true)
    }

    fn route(
        &mut self,
        x: &Server,
        root: Window,
        window: Window,
        event: InputEvent,
    ) -> io::Result<()> {
        if !self.focus(x, window)? {
            return Ok(());
        }
        match event {
            InputEvent::Motion { x: mx, y: my, .. } => {
                let Some(g) = live(x.get_geometry(window).map_err(io::Error::other)?.reply())?
                else {
                    return Ok(());
                };
                if mx < u32::from(g.width) && my < u32::from(g.height) {
                    live(
                        x.warp_pointer(NONE, window, 0, 0, 0, 0, mx as i16, my as i16)
                            .map_err(io::Error::other)?
                            .check(),
                    )?;
                }
            }
            InputEvent::Key { code, down, .. } => {
                let Some(detail) = keycode(code) else {
                    return Ok(());
                };
                if detail < x.setup().min_keycode || detail > x.setup().max_keycode {
                    return Ok(());
                }
                if down && self.keys.insert(detail) {
                    inject(x, KEY_PRESS_EVENT, detail)?;
                } else if !down && self.keys.remove(&detail) {
                    inject(x, KEY_RELEASE_EVENT, detail)?;
                }
            }
            InputEvent::Button { button, down, .. } => {
                let detail = button_code(button)?;
                if down && over(x, root, window)? && self.buttons.insert(detail) {
                    inject(x, BUTTON_PRESS_EVENT, detail)?;
                } else if !down && self.buttons.remove(&detail) {
                    inject(x, BUTTON_RELEASE_EVENT, detail)?;
                }
            }
            InputEvent::Scroll { dy, .. } if over(x, root, window)? => {
                let detail = if dy > 0 { 4 } else { 5 };
                for _ in 0..dy.unsigned_abs() {
                    inject(x, BUTTON_PRESS_EVENT, detail)?;
                    inject(x, BUTTON_RELEASE_EVENT, detail)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl Controller {
    pub(super) fn input(&mut self, event: InputEvent) -> io::Result<()> {
        let surface = match event {
            InputEvent::Reset(id)
            | InputEvent::Close(id)
            | InputEvent::Motion { surface: id, .. }
            | InputEvent::Key { surface: id, .. }
            | InputEvent::Scroll { surface: id, .. }
            | InputEvent::Button { surface: id, .. } => id,
            _ => return Err(invalid("unexpected private X11 viewer state")),
        };
        let Some((&window, _)) = self
            .surfaces
            .iter()
            .find(|(_, entry)| entry.id == surface && entry.bytes != 0)
        else {
            // A frame may have gone away with input in flight.
            return Ok(());
        };
        if let InputEvent::Reset(_) = event {
            return self.seat.reset(&self.x, window);
        }
        if let InputEvent::Close(_) = event {
            self.seat.reset(&self.x, window)?;
            let close = ClientMessageEvent::new(
                32,
                window,
                self.protocols,
                [self.delete, CURRENT_TIME, 0, 0, 0],
            );
            live(
                self.x
                    .send_event(false, window, EventMask::NO_EVENT, close)
                    .map_err(io::Error::other)?
                    .check(),
            )?;
            return Ok(());
        }
        // Keep stacking and focus stable between choosing the target and
        // sending the event. No viewer I/O while owning this server grab.
        self.x
            .grab_server()
            .map_err(io::Error::other)?
            .check()
            .map_err(io::Error::other)?;
        let result = self.seat.route(&self.x, self.root, window, event);
        self.x
            .ungrab_server()
            .map_err(io::Error::other)?
            .check()
            .map_err(io::Error::other)?;
        result
    }
}

fn inject(x: &Server, kind: u8, code: u8) -> io::Result<()> {
    x.xtest_fake_input(kind, code, CURRENT_TIME, NONE, 0, 0, 0)
        .map_err(io::Error::other)?
        .check()
        .map_err(io::Error::other)
}

fn over(x: &Server, root: Window, window: Window) -> io::Result<bool> {
    Ok(x.query_pointer(root)
        .map_err(io::Error::other)?
        .reply()
        .map_err(io::Error::other)?
        .child
        == window)
}

fn keycode(evdev: u32) -> Option<u8> {
    evdev.checked_add(8)?.try_into().ok()
}

fn button_code(button: u32) -> io::Result<u8> {
    Ok(match button {
        0x110 => 1,
        0x111 => 3,
        0x112 => 2,
        0x113 => 8,
        0x114 => 9,
        _ => return Err(invalid("unsupported private X11 button")),
    })
}

#[cfg(test)]
mod tests {
    use super::{button_code, keycode};

    #[test]
    fn converts_linux_input_without_wrapping() {
        assert_eq!(keycode(28), Some(36));
        assert_eq!(keycode(247), Some(255));
        assert_eq!(keycode(248), None);
        assert_eq!(keycode(u32::MAX), None);
        for (offset, button) in [1, 3, 2, 8, 9].into_iter().enumerate() {
            assert_eq!(button_code(0x110 + offset as u32).unwrap(), button);
        }
        assert!(button_code(0x115).is_err());
    }
}
