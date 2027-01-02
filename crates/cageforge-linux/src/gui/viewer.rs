// SPDX-License-Identifier: Apache-2.0

//! Trusted end of a single command's display pair. Execute on the main thread
//! of a dedicated helper with only the host's display bootstrap environment.
//! Reading frames can block. A single worker transfers one message at a time
//! and wakes the UI thread. It has no window or input authority.

mod input;
mod sdl;

use std::collections::BTreeMap;
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use self::sdl::{Event, Video, Window};
use super::wire::{DisplayEvent, InputEvent, check_budget, read_display, write_input};

pub(crate) struct Viewer(Video);

struct Desktop<'a> {
    surfaces: BTreeMap<u32, Surface<'a>>,
    status: Option<Surface<'a>>,
    video: &'a Video,
}

struct Surface<'a> {
    window: Window<'a>,
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewerExit {
    Finished,
    Stop,
}

struct ReaderGuard<'a>(&'a UnixStream);

impl Desktop<'_> {
    fn display(&mut self, event: DisplayEvent) -> io::Result<Option<ViewerExit>> {
        match event {
            DisplayEvent::Finished => return Ok(Some(ViewerExit::Finished)),
            DisplayEvent::Gone(id) => {
                if self.surfaces.remove(&id).is_none() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if self.surfaces.is_empty() {
                    self.status = Some(status(self.video)?);
                }
            }
            DisplayEvent::Frame {
                surface,
                width,
                height,
                pixels,
            } => {
                let count =
                    self.surfaces.len() + usize::from(!self.surfaces.contains_key(&surface));
                let retained = self
                    .surfaces
                    .iter()
                    .filter(|(id, _)| **id != surface)
                    .map(|(_, old)| old.pixels.len())
                    .sum::<usize>();
                check_budget(count, retained, pixels.len())?;
                self.status.take();
                let slot = match self.surfaces.entry(surface) {
                    std::collections::btree_map::Entry::Occupied(old) => {
                        let slot = old.into_mut();
                        slot.width = width;
                        slot.height = height;
                        slot.pixels = pixels;
                        slot
                    }
                    std::collections::btree_map::Entry::Vacant(new) => {
                        let window =
                            self.video
                                .window(c"Cageforge - Private display", width, height)?;
                        new.insert(Surface {
                            window,
                            width,
                            height,
                            pixels,
                        })
                    }
                };
                slot.paint()?;
            }
        }
        Ok(None)
    }

    fn input(&mut self, event: Event, stream: &UnixStream) -> io::Result<Option<ViewerExit>> {
        let id = match event {
            Event::Close(id) | Event::Reset(id) | Event::Paint(id) => id,
            Event::Key { window, .. }
            | Event::Motion { window, .. }
            | Event::Button { window, .. }
            | Event::Scroll { window, .. } => window,
            Event::Other | Event::Display => return Ok(None),
        };
        if let Some(status) = &mut self.status {
            if status.window.id == id {
                match event {
                    Event::Paint(_) => status.paint()?,
                    Event::Close(_) => {
                        write_input(stream, &InputEvent::Stop)?;
                        return Ok(Some(ViewerExit::Stop));
                    }
                    _ => {}
                }
            }
            return Ok(None);
        }
        let Some((&surface, entry)) = self.surfaces.iter_mut().find(|(_, e)| e.window.id == id)
        else {
            // Events for a vanished window never go to the next one.
            return Ok(None);
        };
        match event {
            Event::Paint(_) => entry.paint()?,
            Event::Close(_) => write_input(stream, &InputEvent::Close(surface))?,
            Event::Reset(_) => write_input(stream, &InputEvent::Reset(surface))?,
            _ => {
                let mouse = matches!(
                    event,
                    Event::Motion { .. } | Event::Button { .. } | Event::Scroll { .. }
                );
                let output = input::route(
                    event,
                    surface,
                    entry.window.focused(mouse),
                    entry.window.size(),
                    (entry.width, entry.height),
                );
                for msg in output.into_iter().flatten() {
                    write_input(stream, &msg)?;
                }
            }
        }
        Ok(None)
    }
}

impl Surface<'_> {
    fn paint(&mut self) -> io::Result<()> {
        self.window.paint(self.width, self.height, &mut self.pixels)
    }
}

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Read);
    }
}

impl Viewer {
    pub(crate) fn open() -> io::Result<Self> {
        Video::open().map(Self)
    }

    pub(crate) fn run(self, stream: UnixStream) -> io::Result<ViewerExit> {
        stream.set_nonblocking(false)?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        let video = self.0;
        write_input(&stream, &InputEvent::Ready)?;
        let mut desktop = Desktop {
            surfaces: BTreeMap::new(),
            status: None,
            video: &video,
        };
        // Nothing to pump until a client supplies the first frame.
        if let Some(done) = desktop.display(read_display(&stream)?)? {
            return Ok(done);
        }
        thread::scope(|scope| {
            let (frames, receiver) = mpsc::sync_channel(1);
            let (resume, ack) = mpsc::sync_channel(0);
            let wake = video.waker();
            let reader = &stream;
            let worker = thread::Builder::new()
                .name("private-display".into())
                .spawn_scoped(scope, move || {
                    loop {
                        let frame = read_display(reader);
                        if frames.send(frame).is_err() || !wake() || ack.recv().is_err() {
                            break;
                        }
                    }
                })?;
            // Drop the channels and wake a pending read before joining the worker,
            // including on write errors or early cancellation.
            let _guard = ReaderGuard(&stream);
            let (incoming, ready) = (receiver, resume);
            loop {
                let event = video.wait()?;
                if worker.is_finished() {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if event == Event::Display {
                    let msg = incoming
                        .try_recv()
                        .map_err(|_| io::ErrorKind::BrokenPipe)??;
                    if let Some(done) = desktop.display(msg)? {
                        return Ok(done);
                    }
                    ready.send(()).map_err(|_| io::ErrorKind::BrokenPipe)?;
                } else if let Some(done) = desktop.input(event, &stream)? {
                    return Ok(done);
                }
            }
        })
    }
}

// A separate, fixed local status surface keeps a stop action available
// after the last client window disappears. Its labels are independent of
// window decorations, fonts, paths and application-supplied data.
fn status(video: &Video) -> io::Result<Surface<'_>> {
    let (width, height) = (384u32, 96u32);
    let mut pixels = vec![30u8; (width * height * 4) as usize];
    for (line, text) in ["COMMAND RUNNING", "CLOSE TO STOP"].iter().enumerate() {
        let start = (width as usize - text.len() * 20) / 2;
        for (column, c) in text.chars().enumerate() {
            let glyph = match c {
                'A' => [2, 5, 7, 5, 5],
                'C' => [7, 4, 4, 4, 7],
                'D' => [6, 5, 5, 5, 6],
                'E' => [7, 4, 6, 4, 7],
                'G' => [7, 4, 5, 5, 7],
                'I' => [7, 2, 2, 2, 7],
                'L' => [4, 4, 4, 4, 7],
                'M' => [5, 7, 7, 5, 5],
                'N' => [5, 7, 7, 7, 5],
                'O' => [7, 5, 5, 5, 7],
                'P' => [7, 5, 7, 4, 4],
                'R' => [6, 5, 6, 5, 5],
                'S' => [7, 4, 7, 1, 7],
                'T' => [7, 2, 2, 2, 2],
                'U' => [5, 5, 5, 5, 7],
                _ => [0; 5],
            };
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..3 {
                    if bits & (4 >> col) == 0 {
                        continue;
                    }
                    for dy in 0..4 {
                        let x = start + column * 20 + col * 4;
                        let y = 17 + line * 40 + row * 4 + dy;
                        let offset = (y * width as usize + x) * 4;
                        pixels[offset..offset + 16].fill(242);
                    }
                }
            }
        }
    }
    let window = video.window(c"Cageforge - Command running. Close to stop", width, height)?;
    let mut status = Surface {
        window,
        width,
        height,
        pixels,
    };
    status.paint()?;
    Ok(status)
}

#[cfg(test)]
mod tests;
