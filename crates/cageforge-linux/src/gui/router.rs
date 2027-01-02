// SPDX-License-Identifier: Apache-2.0

//! One viewer serves both isolated display services in auto mode. Surface
//! IDs use separate halves of the address space. At most one complete frame
//! is in transit here. A stalled peer cannot accumulate a queue of frames.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use super::relay::socket;
use super::wire::{
    DisplayEvent, InputEvent, MAX_WINDOWS, check_budget, read_display, read_input, write_display,
    write_input,
};

#[derive(Default)]
struct Windows {
    live: BTreeMap<u32, usize>,
    closed: VecDeque<u32>,
}

const X11: u32 = 1 << 31;

impl Windows {
    fn frame(&mut self, id: u32, size: usize) -> io::Result<()> {
        let count = self.live.len() + usize::from(!self.live.contains_key(&id));
        let retained = self
            .live
            .iter()
            .filter(|(s, _)| **s != id)
            .map(|(_, bytes)| bytes)
            .sum();
        check_budget(count, retained, size)?;
        self.live.insert(id, size);
        Ok(())
    }

    fn gone(&mut self, id: u32) -> io::Result<()> {
        self.live.remove(&id).ok_or_else(invalid)?;
        // A focus event may cross a Gone on the other direction of the
        // socket. Never deliver such input to another window or service.
        if self.closed.len() == MAX_WINDOWS * 2 {
            self.closed.pop_front();
        }
        self.closed.push_back(id);
        Ok(())
    }

    fn route(&self, event: InputEvent, services: &[Option<UnixStream>; 2]) -> io::Result<()> {
        let id = match event {
            InputEvent::Key { surface, .. }
            | InputEvent::Motion { surface, .. }
            | InputEvent::Button { surface, .. }
            | InputEvent::Scroll { surface, .. }
            | InputEvent::Reset(surface)
            | InputEvent::Close(surface) => surface,
            InputEvent::Ready | InputEvent::Stop => return Err(invalid()),
        };
        if !self.live.contains_key(&id) {
            return if self.closed.contains(&id) {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        write_input(services[owner(id)].as_ref().ok_or_else(invalid)?, &event)
    }

    fn display(
        &mut self,
        index: usize,
        event: DisplayEvent,
        viewer: &UnixStream,
    ) -> io::Result<()> {
        match &event {
            DisplayEvent::Frame {
                surface, pixels, ..
            } if owner(*surface) == index && *surface != X11 => {
                self.frame(*surface, pixels.len())?;
            }
            DisplayEvent::Gone(id) if owner(*id) == index => self.gone(*id)?,
            _ => return Err(invalid()),
        }
        write_display(viewer, &event)
    }

    fn retire(&mut self, index: usize, viewer: &UnixStream) -> io::Result<()> {
        while let Some(&id) = self.live.keys().find(|id| owner(**id) == index) {
            self.gone(id)?;
            write_display(viewer, &DisplayEvent::Gone(id))?;
        }
        Ok(())
    }
}

fn owner(surface: u32) -> usize {
    usize::from(surface & X11 != 0)
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid private display route")
}

/// Returns true only after every controller finished. A viewer Stop
/// means the supervisor needs to terminate the entire command tree.
pub(super) fn run(
    viewer: UnixStream,
    wayland: Option<UnixStream>,
    x11: Option<UnixStream>,
) -> io::Result<bool> {
    let mut services = [wayland, x11];
    if services.iter().all(Option::is_none) {
        return Err(invalid());
    }
    viewer.set_nonblocking(false)?;
    viewer.set_read_timeout(Some(Duration::from_secs(5)))?;
    if read_input(&viewer)? != InputEvent::Ready {
        return Err(invalid());
    }
    viewer.set_nonblocking(true)?;
    for service in services.iter().flatten() {
        service.set_nonblocking(true)?;
        write_input(service, &InputEvent::Ready)?;
    }
    let mut windows = Windows::default();
    loop {
        let [wayland, x11] = services
            .each_ref()
            .map(|s| s.as_ref().map_or(-1, AsRawFd::as_raw_fd));
        let mut events = [wayland, x11, viewer.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        match socket::poll(&mut events, -1) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        }
        // Read at most one message per peer per turn for fairness.
        for index in 0..2 {
            if events[index].revents == 0 {
                continue;
            }
            let service = services[index].as_ref().ok_or_else(invalid)?;
            match read_display(service)? {
                DisplayEvent::Finished => {
                    services[index] = None;
                    if services.iter().all(Option::is_none) {
                        write_display(&viewer, &DisplayEvent::Finished)?;
                        return Ok(true);
                    }
                    windows.retire(index, &viewer)?;
                }
                event => windows.display(index, event, &viewer)?,
            }
        }
        if events[2].revents != 0 {
            match read_input(&viewer)? {
                InputEvent::Stop => {
                    let mut result = Ok(());
                    for service in services.iter().flatten() {
                        result = result.and(write_input(service, &InputEvent::Stop));
                    }
                    return result.map(|_| false);
                }
                event => windows.route(event, &services)?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(surface: u32) -> DisplayEvent {
        DisplayEvent::Frame {
            surface,
            width: 1,
            height: 1,
            pixels: vec![7; 4],
        }
    }

    fn pair() -> (UnixStream, UnixStream) {
        let (control, peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        (control, peer)
    }

    #[test]
    fn routes_independent_surfaces_and_finishes_after_both_services() {
        let (v, viewer) = pair();
        let (w, wayland) = pair();
        let (x, x11) = pair();
        let task = std::thread::spawn(move || run(v, Some(w), Some(x)));
        write_input(&viewer, &InputEvent::Ready).unwrap();
        for (service, id) in [(&wayland, 1), (&x11, X11 | 1)] {
            assert_eq!(read_input(service).unwrap(), InputEvent::Ready);
            write_display(service, &frame(id)).unwrap();
            assert_eq!(read_display(&viewer).unwrap(), frame(id));
            write_input(&viewer, &InputEvent::Close(id)).unwrap();
            assert_eq!(read_input(service).unwrap(), InputEvent::Close(id));
        }
        write_display(&wayland, &DisplayEvent::Finished).unwrap();
        assert_eq!(read_display(&viewer).unwrap(), DisplayEvent::Gone(1));
        write_input(&viewer, &InputEvent::Reset(1)).unwrap();
        write_input(&viewer, &InputEvent::Reset(X11 | 1)).unwrap();
        assert_eq!(read_input(&x11).unwrap(), InputEvent::Reset(X11 | 1));
        write_display(&x11, &DisplayEvent::Finished).unwrap();
        assert_eq!(read_display(&viewer).unwrap(), DisplayEvent::Finished);
        assert!(task.join().unwrap().unwrap());
    }

    #[test]
    fn stop_is_broadcast_but_eof_is_an_error() {
        let (v, viewer) = pair();
        let (w, wayland) = pair();
        let (x, x11) = pair();
        write_input(&viewer, &InputEvent::Ready).unwrap();
        write_input(&viewer, &InputEvent::Stop).unwrap();
        assert!(!run(v, Some(w), Some(x)).unwrap());
        for service in [wayland, x11] {
            assert_eq!(read_input(&service).unwrap(), InputEvent::Ready);
            assert_eq!(read_input(&service).unwrap(), InputEvent::Stop);
        }
        let (v, viewer) = pair();
        let (w, wayland) = pair();
        write_input(&viewer, &InputEvent::Ready).unwrap();
        wayland.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(
            run(v, Some(w), None).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn rejects_forged_sources_unknown_windows_and_combined_overflow() {
        let (v, _viewer) = pair();
        let mut state = Windows::default();
        assert!(state.display(0, frame(X11 | 2), &v).is_err());
        assert!(state.display(1, frame(1), &v).is_err());
        assert!(state.display(1, frame(X11), &v).is_err());
        assert!(state.display(0, DisplayEvent::Gone(1), &v).is_err());
        assert!(state.route(InputEvent::Close(1), &[Some(v), None]).is_err());
        for id in 1..=MAX_WINDOWS as u32 {
            state.frame(id, 4).unwrap();
        }
        state.frame(1, 8).unwrap();
        assert!(state.frame(X11 | 1, 4).is_err());
    }
}
