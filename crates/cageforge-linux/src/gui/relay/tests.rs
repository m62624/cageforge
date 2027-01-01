// SPDX-License-Identifier: Apache-2.0

//! Real socket pairs cover transport and FD ownership. The private decoder
//! tests also force exact fragmentation, independent of kernel coalescing.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::{Protocol, Source, run, shm, socket, wayland::Session};

const MAX_WAIT: Duration = Duration::from_secs(3);

struct Link {
    client: UnixStream,
    server: UnixStream,
    worker: JoinHandle<io::Result<()>>,
}

impl Link {
    fn new(protocol: Protocol) -> Self {
        let (client, to_client) = pair();
        let (server, to_server) = pair();
        let worker = thread::spawn(move || run(to_client, to_server, protocol));
        Self {
            client,
            server,
            worker,
        }
    }

    fn forward(&self, request: &[u8]) {
        (&self.client).write_all(request).unwrap();
        read(&self.server, request);
    }

    fn setup(&self) {
        self.forward(&message(1, 1, &[2]));
        for (id, interface, version) in
            [(3, "wl_shm", 1), (4, "wl_compositor", 5), (5, "wl_seat", 4)]
        {
            let advert = registry(id, interface, version, None);
            (&self.server).write_all(&advert).unwrap();
            read(&self.client, &advert);
            self.forward(&registry(id, interface, version, Some(id)));
        }
    }

    fn close(self) {
        self.client.shutdown(Shutdown::Both).unwrap();
        self.worker.join().unwrap().unwrap();
    }

    fn rejected(self, source: Source) {
        let receiver = match source {
            Source::Client => &self.server,
            Source::Server => &self.client,
        };
        assert_eq!((&*receiver).read(&mut [0]).unwrap(), 0);
        assert_eq!(
            self.worker.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

fn pair() -> (UnixStream, UnixStream) {
    let streams = UnixStream::pair().unwrap();
    for s in [&streams.0, &streams.1] {
        s.set_read_timeout(Some(MAX_WAIT)).unwrap();
        s.set_write_timeout(Some(MAX_WAIT)).unwrap();
    }
    streams
}

fn read(mut stream: &UnixStream, expected: &[u8]) {
    let mut data = vec![0; expected.len()];
    stream.read_exact(&mut data).unwrap();
    assert_eq!(data, expected);
}

fn with_file(stream: &UnixStream, bytes: &[u8], file: &File) {
    assert_eq!(
        socket::send(stream, bytes, Some(file)).unwrap(),
        bytes.len()
    );
}

fn receive_file(stream: &UnixStream, expected: &[u8]) -> File {
    let mut wait = [
        libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        },
    ];
    socket::poll(&mut wait, MAX_WAIT.as_millis() as i32).unwrap();
    assert_ne!(wait[0].revents & libc::POLLIN, 0);
    let mut bytes = vec![0; expected.len()];
    let (count, mut rights) = socket::receive(stream, &mut bytes).unwrap();
    assert_eq!(&bytes[..count], &expected[..count]);
    read(stream, &expected[count..]);
    assert_eq!(rights.len(), 1);
    File::from(rights.remove(0))
}

fn message(id: u32, opcode: u32, args: &[u32]) -> Vec<u8> {
    let flags = ((args.len() as u32 + 2) << 18) | opcode;
    [id, flags]
        .iter()
        .chain(args)
        .flat_map(|x| x.to_ne_bytes())
        .collect()
}

fn registry(name: u32, interface: &str, version: u32, bind: Option<u32>) -> Vec<u8> {
    let mut bytes = interface.as_bytes().to_vec();
    bytes.push(0);
    let mut args = vec![name, bytes.len() as u32];
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    args.extend(
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_ne_bytes(*b)),
    );
    args.push(version);
    args.extend(bind);
    message(2, 0, &args)
}

fn populate(session: &mut Session, kind: &str, version: u32) {
    for (src, bytes) in [
        (Source::Client, message(1, 1, &[2])),
        (Source::Server, registry(7, kind, version, None)),
        (Source::Client, registry(7, kind, version, Some(3))),
    ] {
        transfer(session, src, &bytes).unwrap().unwrap();
    }
}

fn transfer(
    session: &mut Session,
    source: Source,
    bytes: &[u8],
) -> io::Result<Option<super::Packet>> {
    let (consumed, packet) = session
        .transfer(source, bytes, &mut VecDeque::new())?
        .unwrap();
    assert_eq!(consumed, bytes.len());
    Ok(packet)
}

#[test]
fn x11_preserves_bytes_and_rejects_control_in_both_directions() {
    let link = Link::new(Protocol::X11);
    let bytes = vec![0x55; 70_000];
    link.forward(&bytes);
    (&link.server).write_all(&bytes).unwrap();
    read(&link.client, &bytes);
    link.close();
    for source in [Source::Client, Source::Server] {
        let link = Link::new(Protocol::X11);
        let sender = if source == Source::Client {
            &link.client
        } else {
            &link.server
        };
        let (sent, mut peer) = pair();
        with_file(sender, b"x", &File::from(OwnedFd::from(sent)));
        link.rejected(source);
        // The kernel still holds the write side if the relay leaked an FD.
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}

#[test]
fn pool_follows_its_buffers_even_after_destroy_and_only_committed_pixels_cross() {
    let link = Link::new(Protocol::Wayland);
    link.setup();
    link.forward(&message(4, 0, &[6]));
    let source = socket::anonymous_memory(64).unwrap();
    let pool = message(3, 0, &[7, 32]);
    let resize = message(7, 2, &[64]);
    (&link.client).write_all(&pool).unwrap();
    // Ancillary arrived after the last byte of create_pool.
    with_file(&link.client, &resize, &source);
    let mirror = receive_file(&link.server, &pool);
    assert_ne!(
        source.metadata().unwrap().ino(),
        mirror.metadata().unwrap().ino()
    );
    assert!(mirror.set_len(0).is_err());
    read(&link.server, &resize);
    link.forward(
        &[
            message(7, 0, &[8, 4, 2, 2, 16, 0]),
            message(7, 1, &[]),
            message(6, 1, &[8, 0, 0]),
        ]
        .concat(),
    );
    source.write_all_at(&[11; 64], 0).unwrap();
    let mut actual = [0; 32];
    mirror.read_exact_at(&mut actual, 0).unwrap();
    assert_eq!(actual, [0; 32]);
    link.forward(&message(6, 6, &[]));
    source.write_all_at(&[99; 64], 0).unwrap();
    mirror.read_exact_at(&mut actual, 0).unwrap();
    let mut expected = [0; 32];
    expected[4..12].fill(11);
    expected[20..28].fill(11);
    assert_eq!(actual, expected);
    link.forward(&message(6, 1, &[8, 0, 0]));
    source.set_len(1).unwrap();
    (&link.client).write_all(&message(6, 6, &[])).unwrap();
    link.rejected(Source::Client);
}

#[test]
fn keyboard_only_receives_an_independent_sealed_copy() {
    let link = Link::new(Protocol::Wayland);
    link.setup();
    link.forward(&message(5, 1, &[6]));
    let key = b"xkb_keymap { };\0";
    let original = socket::anonymous_memory(key.len() as u64).unwrap();
    original.write_all_at(key, 0).unwrap();
    // Deliver an FD before the corresponding event and split the next header.
    let keymap = message(6, 0, &[1, key.len() as u32]);
    with_file(&link.server, &message(5, 0, &[7]), &original);
    read(&link.client, &message(5, 0, &[3]));
    (&link.server).write_all(&keymap[..5]).unwrap();
    (&link.server).write_all(&keymap[5..]).unwrap();
    let copied = receive_file(&link.client, &keymap);
    original.set_len(0).unwrap();
    let mut actual = vec![0; key.len()];
    copied.read_exact_at(&mut actual, 0).unwrap();
    assert_eq!(actual, key);
    assert!(copied.write_all_at(b"!", 0).is_err());
    assert!(copied.set_len(0).is_err());
    link.close();
}

#[test]
fn wrong_resources_are_never_forwarded_as_pixels_or_keymaps() {
    for source in [Source::Client, Source::Server] {
        for file in [
            File::open("/dev/null").unwrap(),
            File::open(std::env::current_exe().unwrap()).unwrap(),
            File::from(OwnedFd::from(pair().0)),
            socket::anonymous_memory(7).unwrap(),
            socket::anonymous_memory((64 << 20) + 1).unwrap(),
        ] {
            let link = Link::new(Protocol::Wayland);
            link.setup();
            if source == Source::Client {
                with_file(&link.client, &message(3, 0, &[7, 8]), &file);
            } else {
                link.forward(&message(5, 1, &[6]));
                with_file(&link.server, &message(6, 0, &[1, 8]), &file);
            }
            link.rejected(source);
        }
    }
}

#[test]
fn orphan_descriptors_and_incomplete_messages_fail_closed() {
    for source in [Source::Client, Source::Server] {
        for partial in [true, false] {
            let link = Link::new(Protocol::Wayland);
            link.setup();
            link.forward(&message(5, 1, &[6]));
            let (sender, frame) = if source == Source::Client {
                (&link.client, message(3, 0, &[7, 8]))
            } else {
                (&link.server, message(6, 0, &[1, 8]))
            };
            if partial {
                with_file(sender, &frame[..7], &socket::anonymous_memory(8).unwrap());
            } else {
                (&*sender).write_all(&frame).unwrap();
            }
            sender.shutdown(Shutdown::Write).unwrap();
            link.rejected(source);
        }
    }
    let link = Link::new(Protocol::Wayland);
    with_file(
        &link.client,
        &message(1, 1, &[2]),
        &socket::anonymous_memory(4).unwrap(),
    );
    read(&link.server, &message(1, 1, &[2]));
    link.client.shutdown(Shutdown::Write).unwrap();
    link.rejected(Source::Client);
}

#[test]
fn fragmentation_does_not_consume_descriptors_early_and_preserves_order() {
    let mut session = Session::new();
    populate(&mut session, "wl_shm", 1);
    let mut fds = VecDeque::from([
        socket::anonymous_memory(8).unwrap().into(),
        socket::anonymous_memory(64).unwrap().into(),
    ]);
    let frame = message(3, 0, &[4, 8]);
    for i in 0..frame.len() {
        assert!(
            session
                .transfer(Source::Client, &frame[..i], &mut fds)
                .unwrap()
                .is_none()
        );
        assert_eq!(fds.len(), 2);
    }
    for data in [frame, message(3, 0, &[5, 64])] {
        let (_, packet) = session
            .transfer(Source::Client, &data, &mut fds)
            .unwrap()
            .unwrap();
        assert!(packet.unwrap().file.is_some());
    }
    assert!(fds.is_empty());
}

#[test]
fn registry_versions_hidden_globals_and_object_lifetime_are_enforced() {
    let mut session = Session::new();
    transfer(&mut session, Source::Client, &message(1, 1, &[2])).unwrap();
    assert!(
        transfer(
            &mut session,
            Source::Server,
            &registry(5, "zwp_linux_dmabuf_v1", 1, None)
        )
        .unwrap()
        .is_none()
    );
    assert!(
        transfer(
            &mut session,
            Source::Client,
            &registry(5, "wl_shm", 1, Some(3))
        )
        .is_err()
    );
    let advert = transfer(
        &mut session,
        Source::Server,
        &registry(6, "wl_shm", 3, None),
    )
    .unwrap()
    .unwrap();
    assert_eq!(advert.bytes, registry(6, "wl_shm", 2, None));
    assert!(
        transfer(
            &mut session,
            Source::Client,
            &registry(6, "wl_shm", 3, Some(3))
        )
        .is_err()
    );
    assert!(
        transfer(
            &mut session,
            Source::Client,
            &registry(6, "wl_seat", 1, Some(3))
        )
        .is_err()
    );
    transfer(
        &mut session,
        Source::Client,
        &registry(6, "wl_shm", 1, Some(3)),
    )
    .unwrap();
    assert!(transfer(&mut session, Source::Client, &message(3, 1, &[])).is_err());
    assert!(transfer(&mut session, Source::Server, &message(1, 1, &[3])).is_err());
    assert!(transfer(&mut session, Source::Client, &message(1, 0, &[3])).is_err());
    transfer(&mut session, Source::Client, &message(1, 0, &[4])).unwrap();
    transfer(&mut session, Source::Server, &message(4, 0, &[1])).unwrap();
    assert!(transfer(&mut session, Source::Client, &message(1, 0, &[4])).is_err());
    transfer(&mut session, Source::Server, &message(1, 1, &[4])).unwrap();
    transfer(&mut session, Source::Client, &message(1, 0, &[4])).unwrap();
}

#[test]
fn seat_binding_exposes_no_clipboard_or_drag_channel() {
    let mut session = Session::new();
    populate(&mut session, "wl_data_device_manager", 3);
    transfer(
        &mut session,
        Source::Server,
        &registry(8, "wl_seat", 4, None),
    )
    .unwrap();
    transfer(
        &mut session,
        Source::Client,
        &registry(8, "wl_seat", 4, Some(4)),
    )
    .unwrap();
    transfer(&mut session, Source::Client, &message(3, 1, &[5, 4])).unwrap();
    transfer(&mut session, Source::Server, &message(5, 5, &[0])).unwrap();
    assert!(transfer(&mut session, Source::Server, &message(5, 5, &[6])).is_err());
    assert!(transfer(&mut session, Source::Server, &message(5, 0, &[6])).is_err());
    assert!(transfer(&mut session, Source::Client, &message(5, 0, &[0, 0, 0, 1])).is_err());
    assert!(transfer(&mut session, Source::Client, &message(5, 1, &[0, 1])).is_err());
    assert!(transfer(&mut session, Source::Client, &message(3, 0, &[6])).is_err());
}

#[test]
fn reject_invalid_image_shapes_keymaps_and_total_size_before_use() {
    let mut limits = shm::Limits::default();
    let max = 64 << 20;
    let (pool, _) = limits
        .create(socket::anonymous_memory(max).unwrap(), max as u32)
        .unwrap();
    let (other, _) = limits
        .create(socket::anonymous_memory(max).unwrap(), max as u32)
        .unwrap();
    assert!(
        limits
            .create(socket::anonymous_memory(4).unwrap(), 4)
            .is_err()
    );
    drop(other);
    assert!(
        limits
            .create(socket::anonymous_memory(4).unwrap(), 4)
            .is_ok()
    );
    assert!(limits.grow(&pool, 8).is_err());
    for [offset, width, height, stride, format] in [
        [1, 1, 1, 4, 0],
        [0, 0, 1, 4, 0],
        [0, 1, 0, 4, 0],
        [0, 1, 1, 3, 0],
        [0, 2, 1, 4, 0],
        [0, 1, 1, 4, 2],
        [0, 1, 4097, 4, 1],
        [0, 4096, 1025, 16384, 1],
        [0, 1, 2, u32::MAX - 3, 1],
        [max as u32 - 4, 1, 2, 4, 0],
    ] {
        assert!(shm::Buffer::new(&pool, offset, width, height, stride, format).is_err());
    }
    for bytes in [b"secret\0".as_slice(), b"xkb_keymap\0foo\0", b"xkb_keymap"] {
        let file = socket::anonymous_memory(bytes.len() as u64).unwrap();
        file.write_all_at(bytes, 0).unwrap();
        assert!(shm::keymap(file, 1, bytes.len() as u32).is_err());
    }
}

#[test]
fn lost_server_and_supervisor_cancellation_wake_an_idle_relay() {
    let link = Link::new(Protocol::X11);
    link.forward(b"abc");
    link.server.shutdown(Shutdown::Both).unwrap();
    assert_eq!(
        link.worker.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let link = Link::new(Protocol::Wayland);
    link.setup();
    link.close();
}

#[test]
fn in_flight_leave_only_hides_a_retired_surface_before_delete_id() {
    let mut session = Session::new();
    populate(&mut session, "wl_seat", 4);
    let req = Source::Client;
    let event = Source::Server;
    transfer(&mut session, event, &registry(8, "wl_compositor", 4, None)).unwrap();
    transfer(&mut session, req, &registry(8, "wl_compositor", 4, Some(4))).unwrap();
    for msg in [
        message(4, 0, &[5]),
        message(3, 0, &[6]),
        message(3, 1, &[7]),
    ] {
        transfer(&mut session, req, &msg).unwrap();
    }
    let leave = [message(6, 1, &[10, 5]), message(7, 2, &[10, 5])];
    for msg in &leave {
        assert!(transfer(&mut session, event, msg).unwrap().is_some());
    }
    transfer(&mut session, req, &message(5, 0, &[])).unwrap();
    for msg in &leave {
        assert!(transfer(&mut session, event, msg).unwrap().is_none());
    }
    transfer(&mut session, event, &message(1, 1, &[5])).unwrap();
    for msg in &leave {
        assert!(transfer(&mut session, event, msg).is_err());
    }
}
