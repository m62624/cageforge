// SPDX-License-Identifier: Apache-2.0

//! Objects and shared memory belong to one client connection. Only XDG
//! toplevel and popup commits become frames. Cursor buffers never do.
//! A pool may be destroyed before its buffers and a buffer before commit.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use wayland_protocols::xdg::shell::server::{
    xdg_popup::{self, XdgPopup},
    xdg_positioner::{self, XdgPositioner},
    xdg_surface::{self, XdgSurface},
    xdg_toplevel::{self, XdgToplevel},
    xdg_wm_base::{self, XdgWmBase},
};
use wayland_server::backend::ClientId;
use wayland_server::protocol::{
    wl_buffer::WlBuffer,
    wl_callback::WlCallback,
    wl_compositor::{self, WlCompositor},
    wl_shm::{self, WlShm},
    wl_shm_pool::{self, WlShmPool},
    wl_surface::{self, WlSurface},
};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource, WEnum};

use super::{Compositor, DisplayEvent, invalid, wire};

pub(super) struct Surface {
    pub id: u32,
    pub wl: WlSurface,
    pub visible: bool,
    pub scale: u32,
    pending_scale: u32,
    shell: Option<XdgSurface>,
    role: Option<Role>,
    configure: Option<u32>,
    configured: bool,
    attachment: Option<Option<(WlBuffer, Image)>>,
    callbacks: Vec<WlCallback>,
}

enum Role {
    Window(XdgToplevel),
    Popup(XdgPopup, (i32, i32)),
}

#[derive(Clone)]
pub(super) struct Image {
    memory: Arc<File>,
    offset: u64,
    stride: u64,
    width: u32,
    height: u32,
}

#[derive(Default)]
struct Position {
    width: AtomicU32,
    height: AtomicU32,
}

impl Surface {
    pub fn close(&self) {
        match &self.role {
            Some(Role::Window(window)) => window.close(),
            Some(Role::Popup(popup, _)) => popup.popup_done(),
            None => {}
        }
    }

    fn commit(
        &mut self,
        serial: u32,
        callbacks: &mut Vec<WlCallback>,
    ) -> io::Result<Option<DisplayEvent>> {
        let mut event = None;
        self.scale = self.pending_scale;
        if let (Some(role), Some(shell)) = (&self.role, &self.shell)
            && !self.configured
            && self.configure.is_none()
        {
            match role {
                Role::Window(top) => top.configure(
                    0,
                    0,
                    (xdg_toplevel::State::Activated as u32)
                        .to_ne_bytes()
                        .to_vec(),
                ),
                Role::Popup(popup, (w, h)) => popup.configure(0, 0, *w, *h),
            }
            shell.configure(serial);
            self.configure = Some(serial);
        }
        if let Some(attachment) = self.attachment.take() {
            if let Some((resource, image)) = attachment {
                if self.role.is_some() {
                    if !self.configured {
                        return Err(invalid());
                    }
                    event = Some(image.frame(self.id)?);
                    self.visible = true;
                }
                if resource.is_alive() {
                    resource.release();
                }
            } else if self.visible {
                event = Some(DisplayEvent::Gone(self.id));
                self.visible = false;
                self.configured = false;
            }
        }
        if callbacks.len() + self.callbacks.len() > 1024 {
            return Err(invalid());
        }
        callbacks.append(&mut self.callbacks);
        Ok(event)
    }
}

impl Image {
    fn frame(&self, surface: u32) -> io::Result<DisplayEvent> {
        let len = wire::frame_bytes(self.width, self.height)?;
        let row_bytes = self.width as usize * 4;
        let end = self
            .stride
            .checked_mul(u64::from(self.height - 1))
            .and_then(|last| self.offset.checked_add(last))
            .and_then(|last| last.checked_add(row_bytes as u64))
            .ok_or_else(invalid)?;
        if self.stride < row_bytes as u64 || end > self.memory.metadata()?.len() {
            return Err(invalid());
        }
        let mut pixels = vec![0; len];
        for (row, dst) in pixels.chunks_exact_mut(row_bytes).enumerate() {
            self.memory
                .read_exact_at(dst, self.offset + self.stride * row as u64)?;
        }
        Ok(DisplayEvent::Frame {
            surface,
            width: self.width,
            height: self.height,
            pixels,
        })
    }
}

impl Dispatch<WlShm, ()> for Compositor {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &WlShm,
        req: wl_shm::Request,
        _: &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        if let wl_shm::Request::CreatePool { id, fd, .. } = req {
            init.init(id, Arc::new(File::from(fd)));
        }
    }
}

impl Dispatch<WlShmPool, Arc<File>> for Compositor {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &WlShmPool,
        req: wl_shm_pool::Request,
        memory: &Arc<File>,
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        if let wl_shm_pool::Request::CreateBuffer {
            id,
            offset,
            width,
            height,
            stride,
            format,
        } = req
        {
            if offset < 0
                || width <= 0
                || height <= 0
                || stride <= 0
                || !matches!(
                    format,
                    WEnum::Value(wl_shm::Format::Argb8888 | wl_shm::Format::Xrgb8888)
                )
            {
                init.post_error(id, 0u32, "invalid private display buffer");
                return;
            }
            init.init(
                id,
                Image {
                    memory: memory.clone(),
                    offset: offset as u64,
                    stride: stride as u64,
                    width: width as u32,
                    height: height as u32,
                },
            );
        }
    }
}

impl Dispatch<WlCompositor, ()> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &WlCompositor,
        req: wl_compositor::Request,
        _: &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        match req {
            wl_compositor::Request::CreateSurface { id } => {
                if state.surfaces.len() >= 128 || state.next_id > i32::MAX as u32 {
                    init.post_error(id, 0u32, "private display surface limit");
                    return;
                }
                let wl = init.init(id, ());
                state.surfaces.push(Surface {
                    id: state.next_id,
                    wl,
                    visible: false,
                    scale: 1,
                    pending_scale: 1,
                    shell: None,
                    role: None,
                    configure: None,
                    configured: false,
                    attachment: None,
                    callbacks: vec![],
                });
                state.next_id += 1;
            }
            wl_compositor::Request::CreateRegion { id } => {
                init.init(id, ());
            }
            _ => {}
        }
    }
}

impl Dispatch<WlSurface, ()> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        wl: &WlSurface,
        req: wl_surface::Request,
        _: &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        let serial = state.serial();
        let Some(surface) = state.surfaces.iter_mut().find(|s| s.wl == *wl) else {
            if let wl_surface::Request::Frame { callback } = req {
                init.post_error(callback, 0u32, "unknown surface");
            }
            state.error = Some(invalid());
            return;
        };
        match req {
            wl_surface::Request::SetBufferScale { scale } if scale > 0 => {
                surface.pending_scale = scale as u32
            }
            wl_surface::Request::SetBufferScale { .. } => state.error = Some(invalid()),
            wl_surface::Request::Attach { buffer, .. } => {
                surface.attachment = Some(if let Some(buffer) = buffer {
                    let Some(image) = buffer.data::<Image>().cloned() else {
                        state.error = Some(invalid());
                        return;
                    };
                    Some((buffer, image))
                } else {
                    None
                });
            }
            wl_surface::Request::Frame { callback } => {
                if surface.callbacks.len() >= 128 {
                    init.post_error(callback, 0u32, "private display frame limit");
                } else {
                    surface.callbacks.push(init.init(callback, ()));
                }
            }
            wl_surface::Request::Commit => match surface.commit(serial, &mut state.callbacks) {
                Ok(Some(event)) => {
                    if matches!(event, DisplayEvent::Gone(_)) {
                        state.seat.forget(wl);
                    }
                    state.send(event);
                }
                Ok(None) => {}
                Err(error) => state.error = Some(error),
            },
            _ => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, wl: &WlSurface, _: &()) {
        if let Some(index) = state.surfaces.iter().position(|s| s.wl == *wl) {
            let removed = state.surfaces.swap_remove(index);
            if removed.visible {
                state.send(DisplayEvent::Gone(removed.id));
            }
        }
    }
}

impl Dispatch<XdgWmBase, ()> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &XdgWmBase,
        req: xdg_wm_base::Request,
        _: &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        match req {
            xdg_wm_base::Request::CreatePositioner { id } => {
                init.init(id, Position::default());
            }
            xdg_wm_base::Request::GetXdgSurface { id, surface } => {
                if let Some(s) = state
                    .surfaces
                    .iter_mut()
                    .find(|s| s.wl == surface && s.shell.is_none())
                {
                    s.shell = Some(init.init(id, surface));
                } else {
                    init.post_error(id, 0u32, "invalid private display role");
                }
            }
            _ => {}
        }
    }
}

impl Dispatch<XdgPositioner, Position> for Compositor {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &XdgPositioner,
        req: xdg_positioner::Request,
        pos: &Position,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let xdg_positioner::Request::SetSize { width, height } = req {
            pos.width
                .store(width.clamp(1, 4096) as u32, Ordering::Relaxed);
            pos.height
                .store(height.clamp(1, 4096) as u32, Ordering::Relaxed);
        }
    }
}

impl Dispatch<XdgSurface, WlSurface> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &XdgSurface,
        req: xdg_surface::Request,
        wl: &WlSurface,
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        let slot = state.surfaces.iter_mut().find(|s| s.wl == *wl);
        match req {
            xdg_surface::Request::GetToplevel { id } => {
                if let Some(s) = slot.filter(|s| s.role.is_none()) {
                    s.role = Some(Role::Window(init.init(id, wl.clone())));
                } else {
                    init.post_error(id, 0u32, "invalid toplevel");
                }
            }
            xdg_surface::Request::GetPopup { id, positioner, .. } => {
                let Some(pos) = positioner.data::<Position>() else {
                    init.post_error(id, 0u32, "invalid positioner");
                    return;
                };
                let size = (
                    pos.width.load(Ordering::Relaxed) as i32,
                    pos.height.load(Ordering::Relaxed) as i32,
                );
                if let Some(s) = slot.filter(|s| s.role.is_none() && size.0 > 0 && size.1 > 0) {
                    s.role = Some(Role::Popup(init.init(id, wl.clone()), size));
                } else {
                    init.post_error(id, 0u32, "invalid popup");
                }
            }
            xdg_surface::Request::AckConfigure { serial } => {
                if let Some(s) = slot.filter(|s| s.configure == Some(serial)) {
                    s.configure = None;
                    s.configured = true;
                } else {
                    state.error = Some(invalid());
                }
            }
            xdg_surface::Request::Destroy => {
                if let Some(s) = slot {
                    s.shell = None;
                }
            }
            _ => {}
        }
    }
}

impl Compositor {
    fn clear_role(&mut self, wl: &WlSurface) {
        if let Some(s) = self.surfaces.iter_mut().find(|s| s.wl == *wl) {
            s.role = None;
            s.configure = None;
            s.configured = false;
            if s.visible {
                s.visible = false;
                let id = s.id;
                self.seat.forget(wl);
                self.send(DisplayEvent::Gone(id));
            }
        }
    }
}

impl Dispatch<XdgToplevel, WlSurface> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &XdgToplevel,
        req: xdg_toplevel::Request,
        wl: &WlSurface,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let xdg_toplevel::Request::Destroy = req {
            state.clear_role(wl);
        }
    }
}

impl Dispatch<XdgPopup, WlSurface> for Compositor {
    fn request(
        state: &mut Self,
        _: &Client,
        popup: &XdgPopup,
        req: xdg_popup::Request,
        wl: &WlSurface,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        match req {
            xdg_popup::Request::Destroy => state.clear_role(wl),
            xdg_popup::Request::Reposition { token, .. } => popup.repositioned(token),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DisplayEvent, Image};
    use std::io::{ErrorKind, Write};
    use std::sync::Arc;

    #[test]
    fn crops_rows_and_rechecks_buffer_bounds_at_commit() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[42, 42, 42, 42, 1, 2, 3, 4, 99, 99, 99, 99, 5, 6, 7, 8])
            .unwrap();
        let image = Image {
            memory: Arc::new(file),
            offset: 4,
            stride: 8,
            width: 1,
            height: 2,
        };
        assert_eq!(
            image.frame(3).unwrap(),
            DisplayEvent::Frame {
                surface: 3,
                width: 1,
                height: 2,
                pixels: vec![1, 2, 3, 4, 5, 6, 7, 8]
            }
        );
        for invalid in [
            Image {
                stride: 3,
                ..image.clone()
            },
            Image {
                offset: u64::MAX,
                ..image.clone()
            },
            Image {
                stride: u64::MAX,
                ..image.clone()
            },
            Image {
                height: 0,
                ..image.clone()
            },
            Image {
                width: u32::MAX,
                ..image.clone()
            },
        ] {
            assert_eq!(invalid.frame(3).unwrap_err().kind(), ErrorKind::InvalidData);
        }
        image.memory.set_len(15).unwrap();
        assert_eq!(image.frame(3).unwrap_err().kind(), ErrorKind::InvalidData);
    }
}
