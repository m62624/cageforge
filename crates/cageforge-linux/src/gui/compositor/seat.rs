// SPDX-License-Identifier: Apache-2.0

//! Input is addressed by the command-local surface ID. Wayland object IDs
//! repeat across connections. Pair each seat object with its owning client
//! before sending any event, including a focus change.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::AsFd;

use wayland_server::protocol::{
    wl_data_device_manager::{self, WlDataDeviceManager},
    wl_keyboard::{self, WlKeyboard},
    wl_pointer::{self, WlPointer},
    wl_seat::{self, WlSeat},
    wl_surface::WlSurface,
};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource};

use super::keyboard::Keymap;
use super::{Compositor, InputEvent};

pub(super) struct Seat {
    keymap: Keymap,
    keyboard: Vec<WlKeyboard>,
    pointer: Vec<WlPointer>,
    key_focus: Option<WlSurface>,
    mouse_focus: Option<WlSurface>,
    pressed: BTreeSet<u32>,
    buttons: BTreeSet<u32>,
}

impl Seat {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            keymap: Keymap::new()?,
            keyboard: vec![],
            pointer: vec![],
            key_focus: None,
            mouse_focus: None,
            pressed: BTreeSet::new(),
            buttons: BTreeSet::new(),
        })
    }

    pub fn prune(&mut self) {
        self.keyboard.retain(Resource::is_alive);
        self.pointer.retain(Resource::is_alive);
        if self.key_focus.as_ref().is_some_and(|s| !s.is_alive()) {
            self.key_focus = None;
            self.pressed.clear();
        }
        if self.mouse_focus.as_ref().is_some_and(|s| !s.is_alive()) {
            self.mouse_focus = None;
            self.buttons.clear();
        }
    }

    // Removing the role can be followed immediately by wl_surface.destroy.
    // Forget the local state without emitting a leave against a disposed ID.
    pub(super) fn forget(&mut self, surface: &WlSurface) {
        if self.key_focus.as_ref() == Some(surface) {
            self.key_focus = None;
            self.pressed.clear();
        }
        if self.mouse_focus.as_ref() == Some(surface) {
            self.mouse_focus = None;
            self.buttons.clear();
        }
    }

    fn reset(&mut self, surface: &WlSurface, serial: u32, time: u32) {
        if self.key_focus.as_ref() == Some(surface) {
            self.key_focus = None;
            self.pressed.clear();
            for k in &self.keyboard {
                if belongs(k, surface) {
                    k.leave(serial, surface);
                }
            }
        }
        if self.mouse_focus.as_ref() == Some(surface) {
            self.mouse_focus = None;
            // The viewer never captures the pointer globally. Finish the
            // implicit Wayland grab even when the release happened outside.
            let held = std::mem::take(&mut self.buttons);
            for p in &self.pointer {
                if belongs(p, surface) {
                    for &button in &held {
                        p.button(serial, time, button, wl_pointer::ButtonState::Released);
                    }
                    p.leave(serial, surface);
                    finish(p);
                }
            }
        }
    }

    fn send(&mut self, wl: &WlSurface, serial: u32, time: u32, event: InputEvent) {
        if let Some(previous) = self.key_focus.clone().filter(|s| s != wl) {
            self.reset(&previous, serial, time);
        }
        if let Some(previous) = self.mouse_focus.clone().filter(|s| s != wl) {
            self.reset(&previous, serial, time);
        }
        if self.key_focus.is_none() {
            self.key_focus = Some(wl.clone());
            for k in &self.keyboard {
                if belongs(k, wl) {
                    k.enter(serial, wl, Vec::new());
                    k.modifiers(serial, 0, 0, 0, 0);
                }
            }
        }
        match event {
            InputEvent::Key { code, down, .. } => {
                let old = modifiers(&self.pressed);
                if !transition(&mut self.pressed, code, down) {
                    return;
                }
                let new = modifiers(&self.pressed);
                let direction = if down {
                    wl_keyboard::KeyState::Pressed
                } else {
                    wl_keyboard::KeyState::Released
                };
                for k in &self.keyboard {
                    if belongs(k, wl) {
                        k.key(serial, time, code, direction);
                        if old != new {
                            k.modifiers(serial, new, 0, 0, 0);
                        }
                    }
                }
            }
            InputEvent::Motion { x, y, .. } => {
                for p in &self.pointer {
                    if belongs(p, wl) {
                        if self.mouse_focus.is_none() {
                            p.enter(serial, wl, f64::from(x), f64::from(y));
                        }
                        p.motion(time, f64::from(x), f64::from(y));
                        finish(p);
                    }
                }
                self.mouse_focus = Some(wl.clone());
            }
            InputEvent::Button { button, down, .. } if self.mouse_focus.is_some() => {
                if !transition(&mut self.buttons, button, down) {
                    return;
                }
                let direction = if down {
                    wl_pointer::ButtonState::Pressed
                } else {
                    wl_pointer::ButtonState::Released
                };
                for p in &self.pointer {
                    if belongs(p, wl) {
                        p.button(serial, time, button, direction);
                        finish(p);
                    }
                }
            }
            InputEvent::Scroll { dy, .. } if self.mouse_focus.is_some() => {
                for p in &self.pointer {
                    if belongs(p, wl) {
                        p.axis(
                            time,
                            wl_pointer::Axis::VerticalScroll,
                            -10.0 * f64::from(dy),
                        );
                        finish(p);
                    }
                }
            }
            _ => {}
        }
    }
}

impl Compositor {
    pub(super) fn input(&mut self, event: InputEvent) {
        let id = match event {
            InputEvent::Key { surface, .. }
            | InputEvent::Button { surface, .. }
            | InputEvent::Motion { surface, .. }
            | InputEvent::Scroll { surface, .. }
            | InputEvent::Reset(surface)
            | InputEvent::Close(surface) => surface,
            InputEvent::Ready | InputEvent::Stop => return,
        };
        let serial = self.serial();
        let time = self.millis();
        // Closing a client can race a queued viewer event. IDs never get
        // reassigned, so it is safe to discard an expired event.
        let Some(surface) = self.surfaces.iter().find(|s| s.visible && s.id == id) else {
            return;
        };
        match event {
            InputEvent::Close(_) => surface.close(),
            InputEvent::Reset(_) => self.seat.reset(&surface.wl, serial, time),
            InputEvent::Motion { surface: id, x, y } => self.seat.send(
                &surface.wl,
                serial,
                time,
                InputEvent::Motion {
                    surface: id,
                    x: x / surface.scale,
                    y: y / surface.scale,
                },
            ),
            _ => self.seat.send(&surface.wl, serial, time, event),
        }
    }
}

impl Dispatch<WlSeat, ()> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &WlSeat,
        req: wl_seat::Request,
        _: &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        match req {
            wl_seat::Request::GetKeyboard { id } if state.seat.keyboard.len() >= 128 => {
                init.post_error(id, 0u32, "private keyboard limit");
            }
            wl_seat::Request::GetPointer { id } if state.seat.pointer.len() >= 128 => {
                init.post_error(id, 0u32, "private pointer limit");
            }
            wl_seat::Request::GetKeyboard { id } => {
                let k = init.init(id, ());
                let map = &state.seat.keymap;
                k.keymap(wl_keyboard::KeymapFormat::XkbV1, map.file.as_fd(), map.size);
                if k.version() >= 4 {
                    k.repeat_info(25, 400);
                }
                state.seat.keyboard.push(k);
            }
            wl_seat::Request::GetPointer { id } => state.seat.pointer.push(init.init(id, ())),
            wl_seat::Request::GetTouch { id } => init.post_error(id, 0u32, "no touch device"),
            _ => {}
        }
    }
}

impl Dispatch<WlDataDeviceManager, ()> for Compositor {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &WlDataDeviceManager,
        req: wl_data_device_manager::Request,
        _: &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        // GTK 3 binds its keyboard only with a data device. The device has
        // no selection, source, offers or drag-and-drop functionality.
        match req {
            wl_data_device_manager::Request::GetDataDevice { id, .. } => {
                init.init(id, ());
            }
            wl_data_device_manager::Request::CreateDataSource { id } => {
                init.post_error(id, 0u32, "data transfer unavailable")
            }
            _ => {}
        }
    }
}

fn transition(held: &mut BTreeSet<u32>, code: u32, down: bool) -> bool {
    if down {
        held.insert(code)
    } else {
        held.remove(&code)
    }
}

fn belongs(resource: &impl Resource, wl: &WlSurface) -> bool {
    resource.id().same_client_as(&wl.id()) && resource.is_alive() && wl.is_alive()
}

fn finish(pointer: &WlPointer) {
    if pointer.version() >= 5 {
        pointer.frame();
    }
}

// The fixed pc105 US keymap uses the core XKB modifier slots. Track
// both sides of each modifier until the last physical release.
fn modifiers(keys: &BTreeSet<u32>) -> u32 {
    keys.iter().fold(0, |mask, key| {
        mask | match key {
            42 | 54 => 1,
            29 | 97 => 4,
            56 | 100 => 8,
            125 | 126 => 64,
            _ => 0,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{modifiers, transition};
    use std::collections::BTreeSet;

    #[test]
    fn delayed_releases_never_reach_the_next_focused_window() {
        for code in [42, 0x110] {
            let mut held = BTreeSet::new();
            assert!(transition(&mut held, code, true));
            assert!(!transition(&mut held, code, true));
            held.clear();
            assert!(!transition(&mut held, code, false));
            assert!(transition(&mut held, code, true));
            assert!(transition(&mut held, code, false));
        }
    }

    #[test]
    fn press_and_release_modifiers_independently() {
        let mut keys = BTreeSet::from([42, 54, 29, 56, 125, 28]);
        assert_eq!(modifiers(&keys), 1 | 4 | 8 | 64);
        keys.remove(&42);
        assert_eq!(modifiers(&keys), 1 | 4 | 8 | 64);
        keys.remove(&54);
        assert_eq!(modifiers(&keys), 4 | 8 | 64);
        keys.clear();
        assert_eq!(modifiers(&keys), 0);
    }
}
