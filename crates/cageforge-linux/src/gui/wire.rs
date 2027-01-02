// SPDX-License-Identifier: Apache-2.0

//! One trusted viewer and one isolated display service own the ends of a
//! fresh socket pair. Neither endpoint may reach a client. Version 1 uses
//! a 24-byte little-endian header and tightly packed, opaque BGRX frames.
//! No names, file descriptors, host protocol messages or text cross this wire.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DisplayEvent {
    Frame {
        surface: u32,
        width: u32,
        height: u32,
        pixels: Vec<u8>,
    },
    Gone(u32),
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputEvent {
    Ready,
    Key {
        surface: u32,
        code: u32,
        down: bool,
    },
    Motion {
        surface: u32,
        x: u32,
        y: u32,
    },
    Button {
        surface: u32,
        button: u32,
        down: bool,
    },
    Scroll {
        surface: u32,
        dy: i32,
    },
    Reset(u32),
    Close(u32),
    Stop,
}

#[derive(Debug, Clone, Copy)]
struct Header {
    kind: u16,
    surface: u32,
    a: u32,
    b: u32,
    len: u32,
}

pub(crate) const MAX_DIMENSION: u32 = 4096;
pub(crate) const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_WINDOWS: usize = 8;
pub(super) const MAX_RETAINED: usize = 64 * 1024 * 1024;
const PACKET_TIMEOUT: Duration = Duration::from_secs(5);
const MAGIC_VERSION: &[u8; 6] = b"CFGV\x01\x00";

impl Header {
    fn encode(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..6].copy_from_slice(MAGIC_VERSION);
        bytes[6..8].copy_from_slice(&self.kind.to_le_bytes());
        for (buf, field) in bytes[8..].as_chunks_mut::<4>().0.iter_mut().zip([
            self.surface,
            self.a,
            self.b,
            self.len,
        ]) {
            buf.copy_from_slice(&field.to_le_bytes());
        }
        bytes
    }

    fn read(stream: &UnixStream) -> io::Result<(Self, Instant)> {
        // Idle clients may have no frames for hours. Once the first byte
        // arrives a *single* deadline covers the rest of the entire message.
        let mut bytes = [0; 24];
        let used = receive(stream, &mut bytes, None)?;
        let deadline = Instant::now() + PACKET_TIMEOUT;
        read_body(stream, &mut bytes[used..], deadline)?;
        if &bytes[..6] != MAGIC_VERSION {
            return Err(invalid());
        }
        let field = |i| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        Ok((
            Self {
                kind: u16::from_le_bytes([bytes[6], bytes[7]]),
                surface: field(8),
                a: field(12),
                b: field(16),
                len: field(20),
            },
            deadline,
        ))
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid private display message",
    )
}

pub(super) fn check_budget(count: usize, retained: usize, incoming: usize) -> io::Result<()> {
    if count > MAX_WINDOWS || incoming > MAX_RETAINED.saturating_sub(retained) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private display limit reached",
        ));
    }
    Ok(())
}

pub(crate) fn frame_bytes(width: u32, height: u32) -> io::Result<usize> {
    if !(1..=MAX_DIMENSION).contains(&width) || !(1..=MAX_DIMENSION).contains(&height) {
        return Err(invalid());
    }
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .filter(|n| *n <= MAX_FRAME_BYTES)
        .ok_or_else(invalid)
}

// Reading through ordinary Read::read would silently discard unexpected
// control messages. A zero-length ancillary buffer makes Linux dispose of
// any rights and signal MSG_CTRUNC, which terminates the channel.
#[allow(unsafe_code)]
fn receive(stream: &UnixStream, bytes: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    loop {
        if let Some(end) = deadline {
            let wait = end
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            let mut fd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: fd is a single initialized pollfd with a live descriptor.
            match unsafe { libc::poll(&mut fd, 1, wait.as_millis().max(1) as i32) } {
                0 => return Err(io::ErrorKind::TimedOut.into()),
                -1 => {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                _ => {}
            }
        }
        // SAFETY: the unused fields of msghdr are zero counts and null pointers.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let flags = if deadline.is_some() {
            libc::MSG_DONTWAIT
        } else {
            0
        };
        // SAFETY: stream owns the socket. iov points into an exclusive writable
        // slice that stays alive until recvmsg returns.
        let count = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, flags) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(invalid());
        }
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        return Ok(count as usize);
    }
}

fn read_body(stream: &UnixStream, mut bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let used = receive(stream, bytes, Some(deadline))?;
        bytes = &mut bytes[used..];
    }
    Ok(())
}

pub(crate) fn read_display(stream: &UnixStream) -> io::Result<DisplayEvent> {
    let (
        Header {
            kind,
            surface,
            a,
            b,
            len,
        },
        deadline,
    ) = Header::read(stream)?;
    match (kind, surface, a, b, len) {
        (1, 1.., width, height, size) if frame_bytes(width, height)? == size as usize => {
            let mut pixels = Vec::new();
            pixels
                .try_reserve_exact(size as usize)
                .map_err(io::Error::other)?;
            pixels.resize(size as usize, 0);
            read_body(stream, &mut pixels, deadline)?;
            Ok(DisplayEvent::Frame {
                surface,
                width,
                height,
                pixels,
            })
        }
        (2, 1.., 0, 0, 0) => Ok(DisplayEvent::Gone(surface)),
        (3, 0, 0, 0, 0) => Ok(DisplayEvent::Finished),
        _ => Err(invalid()),
    }
}

// Do not let one stalled viewer hold a service indefinitely. The
// deadline covers the whole packet including short writes and EINTR.
#[allow(unsafe_code)]
fn send(stream: &UnixStream, header: Header, body: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + PACKET_TIMEOUT;
    for mut bytes in [&header.encode()[..], body] {
        while !bytes.is_empty() {
            let wait = deadline
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            // SAFETY: the descriptor and the entire input slice remain
            // live, and send never modifies this buffer.
            let sent = unsafe {
                libc::send(
                    stream.as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if sent > 0 {
                bytes = &bytes[sent as usize..];
                continue;
            }
            if sent == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
            let mut fd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: a single initialized native pollfd with a live descriptor.
            match unsafe { libc::poll(&mut fd, 1, wait.as_millis().max(1) as i32) } {
                0 => return Err(io::ErrorKind::TimedOut.into()),
                -1 => {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub(crate) fn write_display(stream: &UnixStream, event: &DisplayEvent) -> io::Result<()> {
    let (kind, surface, a, b, body): (_, _, _, _, &[u8]) = match event {
        DisplayEvent::Frame {
            surface,
            width,
            height,
            pixels,
        } if *surface != 0 && frame_bytes(*width, *height)? == pixels.len() => {
            (1, *surface, *width, *height, pixels)
        }
        DisplayEvent::Gone(surface) if *surface != 0 => (2, *surface, 0, 0, &[]),
        DisplayEvent::Finished => (3, 0, 0, 0, &[]),
        _ => return Err(invalid()),
    };
    send(
        stream,
        Header {
            kind,
            surface,
            a,
            b,
            len: body.len() as u32,
        },
        body,
    )
}

fn decode_input(
    Header {
        kind,
        surface,
        a,
        b,
        len,
    }: Header,
) -> io::Result<InputEvent> {
    if len != 0 {
        return Err(invalid());
    }
    Ok(match (kind, surface, a, b) {
        (16, 0, 0, 0) => InputEvent::Ready,
        (17, 1.., code @ 1..=255, 0 | 1) => InputEvent::Key {
            surface,
            code,
            down: b == 1,
        },
        (18, 1.., x, y) if x < MAX_DIMENSION && y < MAX_DIMENSION => {
            InputEvent::Motion { surface, x, y }
        }
        (19, 1.., button @ 0x110..=0x114, 0 | 1) => InputEvent::Button {
            surface,
            button,
            down: b == 1,
        },
        (20, 1.., amount, 0) if (1..=120).contains(&(amount as i32).unsigned_abs()) => {
            InputEvent::Scroll {
                surface,
                dy: amount as i32,
            }
        }
        (21, 1.., 0, 0) => InputEvent::Reset(surface),
        (22, 1.., 0, 0) => InputEvent::Close(surface),
        (23, 0, 0, 0) => InputEvent::Stop,
        _ => return Err(invalid()),
    })
}

pub(crate) fn read_input(stream: &UnixStream) -> io::Result<InputEvent> {
    let (header, _) = Header::read(stream)?;
    decode_input(header)
}

pub(crate) fn write_input(stream: &UnixStream, event: &InputEvent) -> io::Result<()> {
    let (kind, surface, a, b) = match *event {
        InputEvent::Ready => (16, 0, 0, 0),
        InputEvent::Key {
            surface,
            code,
            down,
        } => (17, surface, code, down.into()),
        InputEvent::Motion { surface, x, y } => (18, surface, x, y),
        InputEvent::Button {
            surface,
            button,
            down,
        } => (19, surface, button, down.into()),
        InputEvent::Scroll { surface, dy } => (20, surface, dy as u32, 0),
        InputEvent::Reset(surface) => (21, surface, 0, 0),
        InputEvent::Close(surface) => (22, surface, 0, 0),
        InputEvent::Stop => (23, 0, 0, 0),
    };
    let header = Header {
        kind,
        surface,
        a,
        b,
        len: 0,
    };
    decode_input(header)?;
    send(stream, header, &[])
}

#[cfg(test)]
mod tests {
    use super::{
        DisplayEvent, Header, InputEvent, MAX_FRAME_BYTES, frame_bytes, read_display, read_input,
        write_display, write_input,
    };
    use std::io::{ErrorKind, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn preserves_message_boundaries_in_both_directions() {
        let (viewer, service) = UnixStream::pair().unwrap();
        for message in [
            InputEvent::Ready,
            InputEvent::Key {
                surface: 1,
                code: 28,
                down: false,
            },
            InputEvent::Motion {
                surface: 1,
                x: 10,
                y: 15,
            },
            InputEvent::Button {
                surface: 1,
                button: 0x110,
                down: true,
            },
            InputEvent::Scroll { surface: 1, dy: -2 },
            InputEvent::Reset(1),
            InputEvent::Close(1),
            InputEvent::Stop,
        ] {
            write_input(&viewer, &message).unwrap();
            assert_eq!(read_input(&service).unwrap(), message);
        }
        let frame = DisplayEvent::Frame {
            surface: 2,
            width: 1,
            height: 1,
            pixels: vec![2, 3, 4, 0],
        };
        write_display(&service, &frame).unwrap();
        write_display(&service, &DisplayEvent::Gone(2)).unwrap();
        write_display(&service, &DisplayEvent::Finished).unwrap();
        assert_eq!(read_display(&viewer).unwrap(), frame);
        assert_eq!(read_display(&viewer).unwrap(), DisplayEvent::Gone(2));
        assert_eq!(read_display(&viewer).unwrap(), DisplayEvent::Finished);
    }

    #[test]
    fn rejects_bad_headers_before_allocating_or_consuming_the_body() {
        assert_eq!(frame_bytes(4096, 1024).unwrap(), MAX_FRAME_BYTES);
        assert!(frame_bytes(4096, 1025).is_err());
        let frame = Header {
            kind: 1,
            surface: 1,
            a: 1,
            b: 1,
            len: 4,
        };
        for header in [
            Header { kind: 16, ..frame },
            Header {
                surface: 0,
                ..frame
            },
            Header {
                a: u32::MAX,
                ..frame
            },
            Header { b: 0, ..frame },
            Header {
                len: u32::MAX,
                ..frame
            },
            Header { len: 3, ..frame },
        ] {
            let (viewer, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&header.encode()).unwrap();
            drop(writer);
            assert_eq!(
                read_display(&viewer).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
        for n in 0..28 {
            let (viewer, mut writer) = UnixStream::pair().unwrap();
            let mut msg = frame.encode().to_vec();
            msg.extend_from_slice(&[0; 4]);
            writer.write_all(&msg[..n]).unwrap();
            drop(writer);
            assert_eq!(
                read_display(&viewer).unwrap_err().kind(),
                ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn version_and_input_values_are_checked() {
        let (viewer, mut service) = UnixStream::pair().unwrap();
        let mut bad = Header {
            kind: 3,
            surface: 0,
            a: 0,
            b: 0,
            len: 0,
        }
        .encode();
        bad[4] = 2;
        service.write_all(&bad).unwrap();
        assert_eq!(
            read_display(&viewer).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert!(write_input(&viewer, &InputEvent::Close(0)).is_err());
        assert!(
            write_input(
                &viewer,
                &InputEvent::Motion {
                    surface: 1,
                    x: 4096,
                    y: 0
                }
            )
            .is_err()
        );
        assert!(
            write_input(
                &viewer,
                &InputEvent::Button {
                    surface: 1,
                    button: 42,
                    down: false
                }
            )
            .is_err()
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn unexpected_ancillary_data_is_never_accepted() {
        use std::os::fd::AsRawFd;
        let (viewer, service) = UnixStream::pair().unwrap();
        let one: libc::c_int = 1;
        // SAFETY: the value is an initialized int with the given size.
        let rc = unsafe {
            libc::setsockopt(
                viewer.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&one as *const libc::c_int).cast(),
                size_of_val(&one) as _,
            )
        };
        assert_eq!(rc, 0);
        write_display(&service, &DisplayEvent::Finished).unwrap();
        assert_eq!(
            read_display(&viewer).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn nonblocking_display_stream_survives_short_writes() {
        let (viewer, service) = UnixStream::pair().unwrap();
        service.set_nonblocking(true).unwrap();
        let sender = std::thread::spawn(move || {
            let frame = DisplayEvent::Frame {
                surface: 7,
                width: 640,
                height: 480,
                pixels: vec![0x53; 640 * 480 * 4],
            };
            write_display(&service, &frame).unwrap();
            write_display(&service, &DisplayEvent::Finished).unwrap();
        });
        let DisplayEvent::Frame {
            surface,
            width,
            height,
            pixels,
        } = read_display(&viewer).unwrap()
        else {
            panic!("expected frame")
        };
        assert_eq!((surface, width, height), (7, 640, 480));
        assert_eq!(pixels.len(), 640 * 480 * 4);
        assert!(pixels.iter().all(|v| *v == 0x53));
        assert_eq!(read_display(&viewer).unwrap(), DisplayEvent::Finished);
        sender.join().unwrap();
    }
}
