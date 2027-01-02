// SPDX-License-Identifier: Apache-2.0

//! The two FD-bearing messages always send a fresh local file. The compositor
//! can never map a client file. Only validated pixels cross via positional I/O,
//! so truncation cannot raise SIGBUS and content never determines dimensions.

use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::rc::{Rc, Weak};

use super::super::wire::{MAX_DIMENSION, frame_bytes};
use super::{invalid, socket};

#[derive(Default)]
pub(super) struct Limits {
    live: Vec<Weak<Pool>>,
}

#[derive(Clone)]
pub(super) struct Buffer {
    pool: Rc<Pool>,
    offset: u64,
    stride: u64,
    rows: u64,
    row_bytes: usize,
}

pub(super) struct Pool {
    client: File,
    mirror: File,
    size: Cell<u64>,
}

const MAX_POOLS: usize = 32;
const MAX_POOL_SIZE: u64 = 64 * 1024 * 1024;
const MAX_POOL_TOTAL: u64 = 128 * 1024 * 1024;
const MAX_KEYMAP: u64 = 1024 * 1024;

impl Limits {
    fn check(&mut self, additional: u64) -> io::Result<()> {
        self.live.retain(|pool| pool.strong_count() > 0);
        let used: u64 = self
            .live
            .iter()
            .filter_map(Weak::upgrade)
            .map(|p| p.size.get())
            .sum();
        if used + additional > MAX_POOL_TOTAL {
            return Err(invalid("display pool budget exceeded"));
        }
        Ok(())
    }

    pub(super) fn create(&mut self, client: File, size: u32) -> io::Result<(Rc<Pool>, File)> {
        let size = u64::from(size);
        validate(&client, size, MAX_POOL_SIZE)?;
        self.check(size)?;
        if self.live.len() >= MAX_POOLS {
            return Err(invalid("too many display pools"));
        }
        // wl_shm_pool.resize may grow the declared mapping. The sparse
        // mirror has a fixed upper bound that neither peer can truncate.
        let mirror = socket::anonymous_memory(MAX_POOL_SIZE)?;
        socket::seal(&mirror, false)?;
        let output = mirror.try_clone()?;
        let pool = Rc::new(Pool {
            client,
            mirror,
            size: Cell::new(size),
        });
        self.live.push(Rc::downgrade(&pool));
        Ok((pool, output))
    }

    pub(super) fn grow(&mut self, pool: &Pool, size: u32) -> io::Result<()> {
        let size = u64::from(size);
        if size <= pool.size.get() {
            return Err(invalid("invalid display pool resize"));
        }
        validate(&pool.client, size, MAX_POOL_SIZE)?;
        self.check(size - pool.size.get())?;
        pool.size.set(size);
        Ok(())
    }
}

impl Buffer {
    pub(super) fn new(
        pool: &Rc<Pool>,
        offset: u32,
        width: u32,
        height: u32,
        stride: u32,
        format: u32,
    ) -> io::Result<Self> {
        frame_bytes(width, height)?;
        if !matches!(format, 0 | 1)
            || stride < width * 4
            || !stride.is_multiple_of(4)
            || !offset.is_multiple_of(4)
        {
            return Err(invalid("unsupported Wayland image layout"));
        }
        let (offset, rows, stride) = (u64::from(offset), u64::from(height), u64::from(stride));
        // Wire dimensions are bounded above, both remaining values are widened u32.
        if offset + rows * stride > pool.size.get() {
            return Err(invalid("Wayland image outside pool"));
        }
        Ok(Self {
            pool: Rc::clone(pool),
            offset,
            stride,
            rows,
            row_bytes: width as usize * 4,
        })
    }

    pub(super) fn commit(&self) -> io::Result<()> {
        let Pool {
            client,
            mirror,
            size,
        } = &*self.pool;
        validate(client, size.get(), MAX_POOL_SIZE)?;
        let mut scratch = [0; MAX_DIMENSION as usize * 4];
        let bytes = &mut scratch[..self.row_bytes];
        for row in 0..self.rows {
            let offset = self.offset + self.stride * row;
            client.read_exact_at(bytes, offset)?;
            mirror.write_all_at(bytes, offset)?;
        }
        validate(client, size.get(), MAX_POOL_SIZE)
    }
}

fn validate(file: &File, size: u64, max: u64) -> io::Result<()> {
    let stat = file.metadata()?;
    if size == 0
        || size > max
        || !stat.is_file()
        || stat.nlink() != 0
        || stat.len() < size
        || stat.len() > max
        || !socket::readable_tmpfs(file)?
    {
        return Err(invalid("invalid Wayland shared memory"));
    }
    Ok(())
}

pub(super) fn keymap(source: File, format: u32, size: u32) -> io::Result<File> {
    if format != 1 {
        return Err(invalid("unsupported Wayland keymap format"));
    }
    validate(&source, u64::from(size), MAX_KEYMAP)?;
    let mut bytes = vec![0; size as usize];
    source.read_exact_at(&mut bytes, 0)?;
    if bytes.pop() != Some(0)
        || bytes.contains(&0)
        || !std::str::from_utf8(&bytes).is_ok_and(|v| v.trim_start().starts_with("xkb_keymap"))
    {
        return Err(invalid("invalid Wayland keyboard data"));
    }
    let result = socket::anonymous_memory(u64::from(size))?;
    // The final byte of a freshly extended file is zero.
    result.write_all_at(&bytes, 0)?;
    socket::seal(&result, true)?;
    Ok(result)
}
