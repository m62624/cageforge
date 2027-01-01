// SPDX-License-Identifier: Apache-2.0

//! The viewer runs in its own process with a clean loader environment. Resolve
//! the SDL 2 ABI here so console commands never link or initialize video.
//! Only SDL_PushEvent can leave the viewer's main thread.

#![allow(unsafe_code)]

use super::super::wire::{MAX_DIMENSION, frame_bytes};
use std::ffi::{CStr, c_char, c_void};
use std::io;
use std::ptr::{self, NonNull};

pub(super) struct Window<'a> {
    pub id: u32,
    raw: NonNull<c_void>,
    api: &'a Api,
}

pub(super) struct Video {
    api: Api,
    wake_id: u32,
    _library: Library,
}

struct Library(NonNull<c_void>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Event {
    Display,
    Paint(u32),
    Reset(u32),
    Close(u32),
    Key {
        window: u32,
        scan: u32,
        down: bool,
    },
    Motion {
        window: u32,
        x: i32,
        y: i32,
    },
    Button {
        window: u32,
        x: i32,
        y: i32,
        button: u8,
        down: bool,
    },
    Scroll {
        window: u32,
        dy: i32,
    },
    Other,
}

// SDL 2's public event union occupies 56 bytes on Linux x86_64 and
// aarch64. Only access the defined fields of the active variant. Never
// read a padding byte or follow a pointer from an event.
#[repr(C)]
union NativeEvent {
    kind: u32,
    header: EventHeader,
    key: KeyEvent,
    motion: PointerEvent,
    wheel: WheelEvent,
    storage: [u64; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EventHeader {
    kind: u32,
    timestamp: u32,
    window: u32,
    detail: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KeyEvent {
    kind: u32,
    timestamp: u32,
    window: u32,
    state: u8,
    repeat: u8,
    _padding: [u8; 2],
    scan: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PointerEvent {
    kind: u32,
    timestamp: u32,
    window: u32,
    which: u32,
    button: u8,
    _other: [u8; 3],
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WheelEvent {
    kind: u32,
    timestamp: u32,
    window: u32,
    which: u32,
    x: i32,
    y: i32,
    direction: u32,
}

type Handle = *mut c_void;

// Each field's ABI is bound at its call site. Never accept a symbol name
// or a function pointer from the display service.
macro_rules! functions {
    ($($name:ident: ($($arg:ty),*) $(-> $ret:ty)?),+ $(,)?) => {
        #[allow(non_snake_case)]
        struct Api {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)+
        }

        impl Api {
            fn resolve(lib: &Library) -> io::Result<Self> {
                Ok(Self {
                    $($name: {
                        let symbol = concat!("SDL_", stringify!($name), "\0");
                        // SAFETY: the handle remains live in Video, the name is
                        // NUL terminated and the matching SDL2 prototype is below.
                        let raw = unsafe { libc::dlsym(lib.0.as_ptr(),symbol.as_ptr().cast()) };
                        if raw.is_null() {
                            return Err(unavailable());
                        }
                        // SAFETY: all supported Linux targets use the same pointer
                        // representation for dlsym results and C functions.
                        unsafe { std::mem::transmute::<Handle, unsafe extern "C" fn($($arg),*) $(-> $ret)?>(raw) }
                    },)+
                })
            }
        }
    };
}

functions! {
    SetHintWithPriority: (*const c_char,*const c_char,i32) -> i32,
    Init: (u32) -> i32,
    Quit: (),
    GetCurrentVideoDriver: () -> *const c_char,
    StopTextInput: (),
    EventState: (u32, i32) -> u8,
    RegisterEvents: (i32) -> u32,
    ClearError: (),
    GetError: () -> *const c_char,
    WaitEventTimeout: (*mut NativeEvent,i32) -> i32,
    PushEvent: (*mut NativeEvent) -> i32,
    CreateWindow: (*const c_char,i32,i32,i32,i32,u32) -> Handle,
    DestroyWindow: (Handle),
    GetWindowID: (Handle) -> u32,
    SetWindowMaximumSize: (Handle,i32,i32),
    GetWindowSize: (Handle,*mut i32,*mut i32),
    GetKeyboardFocus: () -> Handle,
    GetMouseFocus: () -> Handle,
    CreateRGBSurfaceFrom: (Handle,i32,i32,i32,i32,u32,u32,u32,u32) -> Handle,
    FreeSurface: (Handle),
    GetWindowSurface: (Handle) -> Handle,
    UpperBlitScaled: (Handle,*const c_void,Handle,*mut c_void) -> i32,
    UpdateWindowSurface: (Handle) -> i32,
}

const VIDEO: u32 = 0x20;
const CENTER: i32 = 0x2fff0000;
const HIDDEN: u32 = 0x08;
const RESIZABLE: u32 = 0x20;

impl Window<'_> {
    pub fn size(&self) -> (i32, i32) {
        let mut w = 0;
        let mut h = 0;
        // SAFETY: the window is live, and these are distinct output slots.
        unsafe { (self.api.GetWindowSize)(self.raw.as_ptr(), &mut w, &mut h) }
        (w, h)
    }

    pub fn focused(&self, pointer: bool) -> bool {
        // SAFETY: the pointers are compared only while Video is live.
        unsafe {
            (self.api.GetKeyboardFocus)() == self.raw.as_ptr()
                && (!pointer || (self.api.GetMouseFocus)() == self.raw.as_ptr())
        }
    }

    pub fn paint(&self, width: u32, height: u32, pixels: &mut [u8]) -> io::Result<()> {
        if frame_bytes(width, height)? != pixels.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (w, h) = self.size();
        if !(1..=MAX_DIMENSION as i32).contains(&w) || !(1..=MAX_DIMENSION as i32).contains(&h) {
            return Err(video_error());
        }
        // SAFETY: a live SDL window owns the destination. The checked
        // stride and dimensions exactly describe pixels, exclusively
        // borrowed until the temporary source surface has been destroyed.
        unsafe {
            let dst = (self.api.GetWindowSurface)(self.raw.as_ptr());
            if dst.is_null() {
                return Err(video_error());
            }
            let src = (self.api.CreateRGBSurfaceFrom)(
                pixels.as_mut_ptr().cast(),
                width as i32,
                height as i32,
                32,
                (width * 4) as i32,
                0xff0000,
                0xff00,
                0xff,
                0,
            );
            if src.is_null() {
                return Err(video_error());
            }
            let status = (self.api.UpperBlitScaled)(src, ptr::null(), dst, ptr::null_mut());
            (self.api.FreeSurface)(src);
            if status != 0 || (self.api.UpdateWindowSurface)(self.raw.as_ptr()) != 0 {
                return Err(video_error());
            }
        }
        Ok(())
    }
}

impl Drop for Window<'_> {
    fn drop(&mut self) {
        // SAFETY: this is the sole owner and Api outlives Window.
        unsafe { (self.api.DestroyWindow)(self.raw.as_ptr()) }
    }
}

impl Video {
    pub fn open() -> io::Result<Self> {
        // SDL's Wayland driver can back its window surface with software
        // Mesa. Require the explicit software renderer environment and
        // never accept an inherited Wayland socket or a fallback driver.
        let selected = std::env::var("SDL_VIDEODRIVER").map_err(|_| unavailable())?;
        if !matches!(selected.as_str(), "wayland" | "x11")
            || std::env::var_os("WAYLAND_SOCKET").is_some()
            || std::env::var("LIBGL_ALWAYS_SOFTWARE").as_deref() != Ok("1")
        {
            return Err(unavailable());
        }
        // SAFETY: constant system SONAME. The dedicated viewer is spawned
        // with host display settings only, never the workload environment.
        let library = Library(
            NonNull::new(unsafe {
                libc::dlopen(
                    c"libSDL2-2.0.so.0".as_ptr(),
                    libc::RTLD_LOCAL | libc::RTLD_NOW,
                )
            })
            .ok_or_else(unavailable)?,
        );
        let api = Api::resolve(&library)?;
        // SAFETY: static, NUL-terminated hint names and values. Video
        // initialization and shutdown are confined to this process's main thread.
        unsafe {
            for (name, value) in [
                (c"SDL_MOUSE_AUTO_CAPTURE", c"0"),
                (c"SDL_RENDER_DRIVER", c"software"),
                (c"SDL_VIDEO_ALLOW_SCREENSAVER", c"1"),
                (c"SDL_NO_SIGNAL_HANDLERS", c"1"),
            ] {
                if (api.SetHintWithPriority)(name.as_ptr(), value.as_ptr(), 2) == 0 {
                    return Err(unavailable());
                }
            }
            // On X11 request a plain image upload, including when the
            // host X server has no GLX extension. SDL's Wayland driver
            // uses a software GL framebuffer to present the same pixels.
            if selected == "x11"
                && (api.SetHintWithPriority)(
                    c"SDL_FRAMEBUFFER_ACCELERATION".as_ptr(),
                    c"0".as_ptr(),
                    2,
                ) == 0
            {
                return Err(unavailable());
            }
            if (api.Init)(VIDEO) != 0 {
                (api.Quit)();
                return Err(unavailable());
            }
            let mut video = Self {
                api,
                wake_id: 0,
                _library: library,
            };
            let driver = (video.api.GetCurrentVideoDriver)();
            if driver.is_null() || CStr::from_ptr(driver).to_bytes() != selected.as_bytes() {
                return Err(unavailable());
            }
            if selected == "wayland" {
                video.probe_framebuffer()?;
            }
            (video.api.StopTextInput)();
            // Ignore text composition, clipboard, file and text drops.
            for kind in [0x302, 0x303, 0x305, 0x900, 0x1000, 0x1001, 0x1002, 0x1003] {
                (video.api.EventState)(kind, 0);
            }
            video.wake_id = (video.api.RegisterEvents)(1);
            if video.wake_id == u32::MAX {
                return Err(unavailable());
            }
            Ok(video)
        }
    }

    // SDL can connect to Wayland even when the software framebuffer
    // provider is missing. Test that path before signalling readiness.
    // Never show the probe, paint it or submit a frame to the desktop.
    fn probe_framebuffer(&self) -> io::Result<()> {
        // SAFETY: the video subsystem is initialized. The temporary window
        // owns any surface returned and is destroyed on both outcomes.
        unsafe {
            let raw = NonNull::new((self.api.CreateWindow)(
                c"".as_ptr(),
                CENTER,
                CENTER,
                16,
                16,
                HIDDEN,
            ))
            .ok_or_else(unavailable)?;
            let surface = (self.api.GetWindowSurface)(raw.as_ptr());
            (self.api.DestroyWindow)(raw.as_ptr());
            if surface.is_null() {
                return Err(unavailable());
            }
        }
        Ok(())
    }

    pub fn window(&self, title: &CStr, width: u32, height: u32) -> io::Result<Window<'_>> {
        frame_bytes(width, height)?;
        // SAFETY: title is NUL terminated. Dimensions are bounded above
        // and SDL owns its own copy of the title after CreateWindow.
        unsafe {
            let raw = NonNull::new((self.api.CreateWindow)(
                title.as_ptr(),
                CENTER,
                CENTER,
                width as i32,
                height as i32,
                RESIZABLE,
            ))
            .ok_or_else(video_error)?;
            let id = (self.api.GetWindowID)(raw.as_ptr());
            let window = Window {
                raw,
                id,
                api: &self.api,
            };
            if id == 0 {
                return Err(video_error());
            }
            (self.api.SetWindowMaximumSize)(
                raw.as_ptr(),
                MAX_DIMENSION as i32,
                MAX_DIMENSION as i32,
            );
            Ok(window)
        }
    }

    pub fn waker(&self) -> impl Fn() -> bool + Send + '_ {
        let push = self.api.PushEvent;
        let id = self.wake_id;
        move || {
            let mut event = NativeEvent { storage: [0; 7] };
            event.kind = id;
            // SAFETY: PushEvent is thread-safe and copies the event.
            // The scoped thread is joined before SDL_Quit/dlclose.
            unsafe { push(&mut event) == 1 }
        }
    }

    pub fn wait(&self) -> io::Result<Event> {
        let mut event = NativeEvent { storage: [0; 7] };
        // SAFETY: SDL's event union has storage for all SDL2 variants and
        // sufficient alignment. Access only fields shared by the active tag.
        unsafe {
            // A timeout only checks for a failed reader wake. It never
            // triggers a repaint or a new request to the command.
            (self.api.ClearError)();
            if (self.api.WaitEventTimeout)(&mut event, 1000) != 1 {
                let error = (self.api.GetError)();
                if !error.is_null() && *error != 0 {
                    return Err(video_error());
                }
                return Ok(Event::Other);
            }
            Ok(match event.kind {
                kind if kind == self.wake_id => Event::Display,
                0x200 => match event.header.detail {
                    3 | 6 | 9 => Event::Paint(event.header.window),
                    2 | 7 | 11 | 13 => Event::Reset(event.header.window),
                    14 => Event::Close(event.header.window),
                    _ => Event::Other,
                },
                0x300 | 0x301 if event.key.repeat == 0 => Event::Key {
                    window: event.key.window,
                    scan: event.key.scan,
                    down: event.kind == 0x300,
                },
                0x400 => Event::Motion {
                    window: event.motion.window,
                    x: event.motion.x,
                    y: event.motion.y,
                },
                0x401 | 0x402 => Event::Button {
                    window: event.motion.window,
                    x: event.motion.x,
                    y: event.motion.y,
                    button: event.motion.button,
                    down: event.kind == 0x401,
                },
                0x403 => Event::Scroll {
                    window: event.wheel.window,
                    dy: if event.wheel.direction == 1 {
                        event.wheel.y.saturating_neg()
                    } else {
                        event.wheel.y
                    },
                },
                // SDL_QUIT can follow a close request on the final window.
                // Only the explicit stop control may terminate a live command.
                _ => Event::Other,
            })
        }
    }
}

impl Drop for Video {
    fn drop(&mut self) {
        // SAFETY: all windows and the event reader have already gone.
        unsafe { (self.api.Quit)() }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: each successful dlopen yields one reference for this object.
        unsafe {
            libc::dlclose(self.0.as_ptr());
        }
    }
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "private display viewer unavailable",
    )
}

fn video_error() -> io::Error {
    io::Error::other("private display viewer failed")
}
