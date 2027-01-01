// SPDX-License-Identifier: Apache-2.0

//! Generate the private seat's US keymap from the system rules only.
//! The display server never opens a layout supplied by the workload.

#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_void};
use std::fs::File;
use std::io::{self, Write};
use std::ptr;

use super::super::relay::socket;

pub(super) struct Keymap {
    pub file: File,
    pub size: u32,
}

#[repr(C)]
struct Names {
    rules: *const c_char,
    model: *const c_char,
    layout: *const c_char,
    variant: *const c_char,
    options: *const c_char,
}

type Handle = *mut c_void;

impl Keymap {
    pub fn new() -> io::Result<Self> {
        // SAFETY: constant library name and loader flags. The isolated
        // compositor starts with a cleared dynamic loader environment.
        let lib = unsafe {
            libc::dlopen(
                c"libxkbcommon.so.0".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        };
        if lib.is_null() {
            return Err(unavailable());
        }
        let result = compile(lib);
        // SAFETY: all XKB objects are released before returning from compile.
        unsafe {
            libc::dlclose(lib);
        }
        result
    }
}

fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "private keymap unavailable")
}

fn compile(lib: Handle) -> io::Result<Keymap> {
    macro_rules! symbol {
        ($name:literal,$ty:ty) => {{
            // SAFETY: lib is the live xkbcommon handle. Each constant name
            // below is paired with its exact public C ABI function type.
            let ptr = unsafe { libc::dlsym(lib, $name.as_ptr()) };
            if ptr.is_null() {
                return Err(unavailable());
            }
            unsafe { std::mem::transmute::<Handle, $ty>(ptr) }
        }};
    }
    let init = symbol!(c"xkb_context_new", unsafe extern "C" fn(i32) -> Handle);
    let include = symbol!(
        c"xkb_context_include_path_append",
        unsafe extern "C" fn(Handle, *const c_char) -> i32
    );
    let create = symbol!(
        c"xkb_keymap_new_from_names",
        unsafe extern "C" fn(Handle, *const Names, i32) -> Handle
    );
    let serialize = symbol!(
        c"xkb_keymap_get_as_string",
        unsafe extern "C" fn(Handle, i32) -> *mut c_char
    );
    let drop_map = symbol!(c"xkb_keymap_unref", unsafe extern "C" fn(Handle));
    let drop_ctx = symbol!(c"xkb_context_unref", unsafe extern "C" fn(Handle));
    let names = Names {
        rules: c"evdev".as_ptr(),
        model: c"pc105".as_ptr(),
        layout: c"us".as_ptr(),
        variant: c"".as_ptr(),
        options: c"".as_ptr(),
    };
    // SAFETY: no default includes or environment names. The context and
    // map each own one reference. The returned NUL-terminated XKB v1
    // string has a separate allocation which must be released with free.
    unsafe {
        let ctx = init(1 | 2);
        if ctx.is_null() {
            return Err(unavailable());
        }
        let map = if include(ctx, c"/usr/share/X11/xkb".as_ptr()) == 1 {
            create(ctx, &names, 0)
        } else {
            ptr::null_mut()
        };
        drop_ctx(ctx);
        if map.is_null() {
            return Err(unavailable());
        }
        let text = serialize(map, 1);
        drop_map(map);
        if text.is_null() {
            return Err(unavailable());
        }
        let result = sealed(CStr::from_ptr(text).to_bytes_with_nul());
        libc::free(text.cast());
        result
    }
}

fn sealed(bytes: &[u8]) -> io::Result<Keymap> {
    if bytes.len() > 1024 * 1024 || !bytes.starts_with(b"xkb_keymap") {
        return Err(unavailable());
    }
    let mut file = socket::anonymous_memory(bytes.len() as u64)?;
    file.write_all(bytes)?;
    socket::seal(&file, true)?;
    Ok(Keymap {
        file,
        size: bytes.len() as u32,
    })
}
