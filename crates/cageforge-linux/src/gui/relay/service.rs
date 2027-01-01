// SPDX-License-Identifier: Apache-2.0

//! Accept clients only after the isolated controller has its display and
//! a ready viewer. Each client has its own protocol filter and connection.
//! A dropped control channel cancels and joins every outstanding worker.

use std::array;
use std::io;
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::super::channel;
use super::{Protocol, invalid, socket};

struct Client {
    completion: UnixStream,
    cancel: [UnixStream; 2],
    worker: Option<JoinHandle<io::Result<()>>>,
}

const MAX_CLIENTS: usize = 16;
const SOURCES: usize = MAX_CLIENTS + 2;

impl Client {
    fn start(protocol: Protocol, client: UnixStream, private: UnixStream) -> io::Result<Self> {
        let (completion, notify) = UnixStream::pair()?;
        let cancel = [client.try_clone()?, private.try_clone()?];
        let worker = thread::Builder::new()
            .name("private-client".into())
            .spawn(move || {
                let result = super::run(client, private, protocol);
                drop(notify);
                // Xvfb closes an individual stream after rejecting its
                // cookie. Server liveness is checked on the controller's
                // separate authenticated connection. Preserve malformed
                // transfers and every other transport failure as errors.
                match result {
                    Err(error)
                        if protocol == Protocol::X11
                            && error.kind() == io::ErrorKind::UnexpectedEof =>
                    {
                        Ok(())
                    }
                    other => other,
                }
            })?;
        Ok(Self {
            completion,
            cancel,
            worker: Some(worker),
        })
    }

    fn finish(mut self) -> io::Result<()> {
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| invalid("private display client worker failed"))??;
        }
        Ok(())
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            // Backpressure can suspend polling either half of the pair.
            for stream in &self.cancel {
                let _ = stream.shutdown(Shutdown::Both);
            }
            let _ = worker.join();
        }
    }
}

pub(crate) fn serve(
    incoming: UnixStream,
    protocol: Protocol,
    marker: u8,
    controller: impl FnOnce(UnixStream) -> io::Result<()> + Send,
    connect: impl Fn(&UnixStream) -> io::Result<UnixStream>,
) -> io::Result<()> {
    let (control, worker) = UnixStream::pair()?;
    thread::scope(|scope| {
        let controller = thread::Builder::new()
            .name("private-frames".into())
            .spawn_scoped(scope, move || controller(worker))?;
        let clients = accept(incoming, &control, protocol, marker, connect);
        let _ = control.shutdown(Shutdown::Write);
        let result = controller
            .join()
            .map_err(|_| invalid("private display controller failed"))?;
        clients.and(result)
    })
}

pub(crate) fn watch(fd: i32) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn accept(
    incoming: UnixStream,
    control: &UnixStream,
    protocol: Protocol,
    marker: u8,
    connect: impl Fn(&UnixStream) -> io::Result<UnixStream>,
) -> io::Result<()> {
    let mut start = [watch(control.as_raw_fd())];
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let millis = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        match socket::poll(&mut start, millis as i32) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && millis != 0 => continue,
            other => break other?,
        }
    }
    if start[0].revents == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut ready = [0];
    let (n, rights) = loop {
        match socket::receive(control, &mut ready) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            other => break other?,
        }
    };
    if n != 1 || ready[0] != marker || !rights.is_empty() {
        return Err(invalid("private display controller did not start"));
    }
    loop {
        match socket::send(&incoming, &ready, None) {
            Ok(1) => break,
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    let mut clients: [Option<Client>; MAX_CLIENTS] = array::from_fn(|_| None);
    loop {
        let mut events = [watch(-1); SOURCES];
        events[0] = watch(incoming.as_raw_fd());
        events[1] = watch(control.as_raw_fd());
        for (slot, event) in clients.iter().zip(&mut events[2..]) {
            if let Some(client) = slot {
                *event = watch(client.completion.as_raw_fd());
            }
        }
        match socket::poll(&mut events, -1) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        }
        if events[1].revents != 0 {
            // Join the controller to distinguish a viewer Stop from failure.
            return Ok(());
        }
        for (slot, event) in clients.iter_mut().zip(&events[2..]) {
            if event.revents != 0
                && let Some(client) = slot.take()
            {
                client.finish()?;
            }
        }
        if events[0].revents == 0 {
            continue;
        }
        let client = match channel::receive(&incoming) {
            Ok(Some((kind, stream))) if kind == protocol => stream,
            Ok(Some(_)) => return Err(invalid("unexpected private display protocol")),
            Ok(None) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        };
        let slot = clients
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or_else(|| invalid("too many private display clients"))?;
        *slot = Some(Client::start(protocol, client, connect(control)?)?);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::{Read, Write};

    #[test]
    fn x11_setup_rejection_closes_only_the_client_connection() {
        let (mut app, relay) = UnixStream::pair().unwrap();
        let (mut server, peer) = UnixStream::pair().unwrap();
        let client = Client::start(Protocol::X11, relay, peer).unwrap();
        // An X server sends SetupFailed and closes without waiting for the
        // client to disconnect. Keep the client open until the relay exits.
        let failed = [0, 0, 11, 0, 0, 0, 0, 0];
        server.write_all(&failed).unwrap();
        drop(server);
        app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, failed);
        client.finish().unwrap();

        let (_app, relay) = UnixStream::pair().unwrap();
        let (server, peer) = UnixStream::pair().unwrap();
        let client = Client::start(Protocol::Wayland, relay, peer).unwrap();
        drop(server);
        assert_eq!(
            client.finish().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn bounds_active_clients_and_joins_workers_on_failure() {
        let (command, incoming) = UnixStream::pair().unwrap();
        let (control, mut private) = UnixStream::pair().unwrap();
        private.write_all(&[0x11]).unwrap();
        let mut users = Vec::new();
        for _ in 0..=MAX_CLIENTS {
            let (user, client) = UnixStream::pair().unwrap();
            channel::send(&command, Protocol::Wayland, client).unwrap();
            users.push(user);
        }
        let sockets = RefCell::new(Vec::new());
        let result = accept(incoming, &control, Protocol::Wayland, 0x11, |_| {
            let (server, relay) = UnixStream::pair()?;
            sockets.borrow_mut().push(server);
            Ok(relay)
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(sockets.borrow().len(), MAX_CLIENTS);
        for mut user in users {
            user.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            assert_eq!(user.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn foreign_protocol_never_reaches_private_server() {
        let (command, incoming) = UnixStream::pair().unwrap();
        let (control, mut private) = UnixStream::pair().unwrap();
        let (_user, client) = UnixStream::pair().unwrap();
        private.write_all(&[0x12]).unwrap();
        channel::send(&command, Protocol::Wayland, client).unwrap();
        let result = accept(incoming, &control, Protocol::X11, 0x12, |_| {
            panic!("connected before verifying the client protocol")
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}
