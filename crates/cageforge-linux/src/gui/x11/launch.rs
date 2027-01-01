// SPDX-License-Identifier: Apache-2.0

//! Run only inside the display service's private mount, PID and network
//! namespaces. The supervisor supplies an authenticated control pair, a
//! command-specific cookie and a verified /usr/bin/Xvfb mount. No project,
//! desktop or session bus is visible here. The server has a private /tmp,
//! a minimal /proc for pinned FDs, and the software XKB runtime.

mod server;

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;

use self::server::Server;
use super::super::relay::service::watch;
use super::super::relay::{Protocol, service, socket};
use super::{READY, invalid, run};

pub(crate) fn serve(incoming: UnixStream, display: UnixStream, cookie: [u8; 16]) -> io::Result<()> {
    serve_at(incoming, display, cookie, Path::new("/usr/bin/Xvfb"))
}

pub(super) fn serve_at(
    incoming: UnixStream,
    display: UnixStream,
    cookie: [u8; 16],
    path: &Path,
) -> io::Result<()> {
    let server = Server::start(path, &cookie)?;
    let authenticated = server.connect()?;
    service::serve(
        incoming,
        Protocol::X11,
        READY,
        move |worker| run(authenticated, cookie, display, worker),
        |_| server.connect(),
    )
}
