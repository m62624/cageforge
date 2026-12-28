// SPDX-License-Identifier: Apache-2.0
//! Linux release benchmark. Build with library.sh, run in a private scratch directory.
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::{self, File};
use std::hint::black_box;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use cageforge::*;
use sha2::{Digest, Sha256};

struct Counting;
#[global_allocator]
static ALLOCATOR: Counting = Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: forward the exact layout and pointers to System. The counters allocate nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn counter(path: &str, name: &str) -> u64 {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn cpu_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one initialized timespec.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) },
        0
    );
    (time.tv_sec * 1_000_000_000 + time.tv_nsec) as u64
}

fn measure<T>(label: &str, size: usize, n: usize, mut task: impl FnMut() -> T) {
    let read = counter("/proc/self/io", "read_bytes:");
    let logical = counter("/proc/self/io", "rchar:");
    let cpu = cpu_ns();
    let start = Instant::now();
    let count = ALLOCS.load(Relaxed);
    let bytes = BYTES.load(Relaxed);
    for _ in 0..n {
        black_box(task());
    }
    let bytes = BYTES.load(Relaxed) - bytes;
    let count = ALLOCS.load(Relaxed) - count;
    let elapsed = start.elapsed().as_nanos();
    let cpu = cpu_ns() - cpu;
    let logical = counter("/proc/self/io", "rchar:") - logical;
    let read = counter("/proc/self/io", "read_bytes:") - read;
    let rss = counter("/proc/self/status", "VmHWM:");
    println!("sample,{label},{size},{n},{elapsed},{cpu},{count},{bytes},{logical},{read},{rss}");
}

fn ownership(size: usize) {
    let mut environment = EnvironmentSpec::inherit_core();
    let mut args = vec!["/usr/bin/true".to_owned()];
    let mut rules = vec![];
    for i in 0..size {
        let text = format!("argument{i:04}");
        environment = environment.with_var(format!("VAR{i}"), &text).unwrap();
        args.push(text);
        rules.push(FilesystemRule::new(
            PathSelector::absolute(format!("/tmp/owner-{i}")).unwrap(),
            Access::Read,
        ));
    }
    let command = CommandRequest::from_argv(&args)
        .unwrap()
        .with_environment(environment.clone());
    let policy = SandboxPolicy::new(
        FilesystemPolicy::restricted(rules),
        NetworkPolicy::disabled(),
    );
    let limit = PolicyCeiling::new(policy.clone(), environment.clone());
    let builder = || {
        Sandbox::builder()
            .approval(PermissionMode::Preflight)
            .paths((0..size).map(|i| format!("/tmp/rule-{i}")), Access::Deny)
    };
    let sandbox = builder().build().unwrap();
    let session = sandbox.start().unwrap();
    #[cfg(previous)]
    let backend = LinuxBackend::new(NativeSandboxConfig::new()).unwrap();
    let plan = || {
        #[cfg(previous)]
        {
            let mut b = session.command(&args[0]).args(&args[1..]);
            for (i, text) in args[1..].iter().enumerate() {
                b = b.env(format!("VAR{i}"), text);
            }
            b.plan().unwrap()
        }
        #[cfg(not(previous))]
        {
            session.plan(&command).unwrap()
        }
    };
    let planned = plan();
    let request = planned.clone().request().build().unwrap();
    for _ in 0..11 {
        measure("sandbox", size, 5, || builder().build().unwrap());
        measure("reuse", size, 500, || sandbox.clone());
        measure("session", size, 10, || sandbox.start().unwrap());
        measure("compose", size, 5, || {
            compose(CompositionRequest::new(&policy, &environment, &limit)).unwrap()
        });
        measure("intersect", size, 50, || limit.intersect(&limit));
        measure("command_clone", size, 500, || command.clone());
        measure("plan", size, 25, plan);
        measure("plan_clone", size, 500, || planned.clone());
        measure("request", size, 3, || {
            planned.clone().request().build().unwrap()
        });
        measure("check", size, 3, || {
            #[cfg(previous)]
            request.check(&backend).unwrap();
            #[cfg(not(previous))]
            request.check().unwrap();
        });
    }
    session.shutdown().unwrap();
}

fn stream(path: &Path, kib: usize) {
    let mut file = File::open(path).unwrap();
    let mut block = vec![0; kib * 1024];
    let mut hash = Sha256::new();
    loop {
        let count = file.read(&mut block).unwrap();
        if count == 0 {
            break;
        }
        hash.update(&block[..count]);
    }
    black_box(hash.finalize());
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap();
    let size = args.next().unwrap().parse::<usize>().unwrap();
    if mode == "ownership" {
        return ownership(size);
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("true");
    fs::copy("/usr/bin/true", &path).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len((size as u64) << 20)
        .unwrap();
    if mode == "buffer" || mode == "read-count" {
        let kib = args.next().unwrap().parse::<usize>().unwrap();
        let workers = args.next().unwrap().parse::<usize>().unwrap();
        assert!(kib > 0 && workers > 0);
        let run = || {
            if workers == 1 {
                stream(&path, kib);
            } else {
                std::thread::scope(|s| {
                    for _ in 0..workers {
                        s.spawn(|| stream(&path, kib));
                    }
                });
            }
        };
        if mode == "read-count" {
            // Each /proc read contributes to the next sample. Measure the
            // counter's own cost separately, outside the timed benchmark.
            let calls = || counter("/proc/self/io", "syscr:");
            let initial = calls();
            let before = calls();
            run();
            let raw = calls() - before;
            let overhead = before - initial;
            let net = raw.checked_sub(overhead).unwrap();
            println!("read-count,{size},{kib},{workers},{raw},{overhead},{net}");
        } else {
            for _ in 0..8 {
                measure(&format!("stream-{kib}-{workers}"), size, 1, run);
            }
        }
        return;
    }
    assert_eq!(mode, "launch");
    let sandbox = Sandbox::builder()
        .path(directory.path(), Access::Read)
        .approval(PermissionMode::Preflight)
        .build()
        .unwrap();
    let session = sandbox.start().unwrap();
    #[cfg(previous)]
    let backend = LinuxBackend::new(NativeSandboxConfig::new()).unwrap();
    let authority = GrantAuthority::new();
    for _ in 0..12 {
        measure("launch", size, 1, || {
            let req = session.command(&path).request().build().unwrap();
            #[cfg(previous)]
            req.check(&backend).unwrap();
            #[cfg(not(previous))]
            req.check().unwrap();
            let grant = authority.approve(&req, PermissionScope::Launch).unwrap();
            assert!(req.spawn(grant).unwrap().wait().unwrap().success());
        });
    }
    session.shutdown().unwrap();
}
