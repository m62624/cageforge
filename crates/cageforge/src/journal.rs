// SPDX-License-Identifier: Apache-2.0

//! A bounded producer queue and a single file owner per trace journal.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{DiagnosticTraceEvent, TraceSink};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};

const BATCH_BYTES: usize = 32 * 1024;

/// An append-only JSON Lines writer for one execution. Each producer enqueues
/// observations without waiting for file I/O. Dropping the journal drains it.
///
/// Choose a private file outside writable sandbox paths. Events can contain
/// file names and network addresses. For a launch that requires a grant,
/// use [crate::LaunchRequest::spawn_with_journal].
///
/// ```no_run
/// use cageforge::{ChildCompletion, Session, StdioMode, TraceJournal};
/// use std::path::Path;
///
/// fn trace_version(
///     session: &Session,
///     tool: &Path,
///     log: &Path,
/// ) -> Result<ChildCompletion, Box<dyn std::error::Error>> {
///     let mut child = session.command(tool)
///         .arg("--version")
///         .stdin(StdioMode::Inherit)
///         .stdout(StdioMode::Inherit)
///         .stderr(StdioMode::Inherit)
///         .spawn_with_journal(TraceJournal::open(log)?)?;
///     Ok(child.wait()?)
/// }
/// ```
pub struct TraceJournal {
    sender: Arc<Sender>,
    shutdown: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

#[derive(Serialize)]
struct Entry<'a> {
    schema_version: u8,
    run_id: &'a str,
    sequence: u64,
    #[serde(flatten)]
    record: Record<'a>,
}

#[derive(Debug)]
struct Sender {
    events: mpsc::Sender<DiagnosticTraceEvent>,
    dropped: Arc<AtomicU64>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Record<'a> {
    Event { event: &'a DiagnosticTraceEvent },
    Dropped { count: u64 },
}

impl TraceJournal {
    /// Opens a local regular file for append and starts the background writer.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("expected a regular file"));
        }
        let (events, rx) = mpsc::channel(256);
        let (shutdown, stop) = oneshot::channel();
        let dropped = Arc::new(AtomicU64::new(0));
        let sender = Arc::new(Sender {
            events,
            dropped: dropped.clone(),
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let worker = thread::Builder::new()
            .name("cageforge-trace-writer".into())
            .spawn(move || runtime.block_on(write_events(file, rx, dropped, stop)))?;
        Ok(Self {
            sender,
            shutdown: Some(shutdown),
            worker: Some(worker),
        })
    }

    /// Returns a nonblocking event sink valid until the journal is closed.
    pub fn sink(&self) -> Arc<dyn TraceSink> {
        self.sender.clone()
    }

    /// Drains accepted events and reports any background write error.
    pub fn finish(mut self) -> io::Result<()> {
        self.close()
    }

    fn close(&mut self) -> io::Result<()> {
        if let Some(done) = self.shutdown.take() {
            let _ = done.send(());
        }
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("diagnostic log writer stopped"))??;
        }
        Ok(())
    }
}

impl Drop for TraceJournal {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl TraceSink for Sender {
    fn emit(&self, event: &DiagnosticTraceEvent) {
        match self.events.try_reserve() {
            Ok(slot) => {
                slot.send(event.clone());
            }
            Err(_) => self.dropped(1),
        }
    }

    fn dropped(&self, count: u64) {
        self.dropped.fetch_add(count, Ordering::Relaxed);
    }
}

async fn write_events(
    mut file: File,
    mut rx: mpsc::Receiver<DiagnosticTraceEvent>,
    dropped: Arc<AtomicU64>,
    mut stop: oneshot::Receiver<()>,
) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let run_id = format!(
        "{:x}-{time:x}-{:x}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let mut seq = 0u64;
    // Keep complete lines together in each append, including when several
    // CLI processes write to the same local regular file.
    let mut batch = Vec::with_capacity(BATCH_BYTES);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut closing = false;
    loop {
        let mut finished = false;
        tokio::select! {
            _ = &mut stop, if !closing => { closing = true; rx.close(); }
            item = rx.recv() => match item {
                Some(mut event) => {
                    seq += 1;
                    event.sequence = seq;
                    write_entry(&mut batch, &run_id, seq, Record::Event { event: &event })?;
                    if batch.len() < BATCH_BYTES { continue; }
                }
                None => finished = true,
            },
            _ = tick.tick() => {}
        }
        let count = dropped.swap(0, Ordering::Relaxed);
        if count != 0 {
            seq += 1;
            write_entry(&mut batch, &run_id, seq, Record::Dropped { count })?;
        }
        file.write_all(&batch)?;
        batch.clear();
        if finished {
            return Ok(());
        }
    }
}

fn write_entry(
    writer: &mut impl Write,
    run_id: &str,
    sequence: u64,
    record: Record<'_>,
) -> io::Result<()> {
    serde_json::to_writer(
        &mut *writer,
        &Entry {
            schema_version: 1,
            run_id,
            sequence,
            record,
        },
    )?;
    writer.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DiagnosticTraceOptions, DiagnosticTraceRecorder, LinuxAccess, LinuxFileOpen,
        LinuxNetworkAccess, LinuxNetworkSyscall, LinuxOpenSyscall,
    };

    #[test]
    fn native_records_and_queue_overflow_are_visible_in_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("trace.jsonl");
        let (events, rx) = mpsc::channel(3);
        let dropped = Arc::new(AtomicU64::new(0));
        let sender = Arc::new(Sender {
            events,
            dropped: dropped.clone(),
        });
        let mut recorder =
            DiagnosticTraceRecorder::new(DiagnosticTraceOptions::new(0, 0)).with_sink(sender);
        let connect = |target: &str, result| {
            LinuxAccess::Network(LinuxNetworkAccess {
                tid: 2,
                syscall: LinuxNetworkSyscall::Connect,
                target: Some(target.into()),
                result,
            })
        };
        recorder.record_windows_file_open(crate::WindowsFileOpen {
            pid: 37,
            path: r"\Device\HarddiskVolume2\fixture.ini".into(),
            ntstatus: 0xc000_0022,
        });
        recorder.record_linux_accesses(
            &[
                LinuxAccess::File(LinuxFileOpen {
                    tid: 2,
                    syscall: LinuxOpenSyscall::Openat,
                    target: Some("settings.toml".into()),
                    dirfd: -100,
                    flags: Some(0),
                    result: -2,
                }),
                connect("127.0.0.1:8080", 0),
                connect("127.0.0.1:8081", -111),
            ],
            0,
            true,
        );
        drop(recorder);
        let (_shutdown, stop) = oneshot::channel();
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(write_events(
                File::create(&path).unwrap(),
                rx,
                dropped,
                stop,
            ))
            .unwrap();
        let mut rows = Vec::new();
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let mut entry: serde_json::Value = serde_json::from_str(line).unwrap();
            entry["run_id"] = "RUN".into();
            rows.push(serde_json::to_string(&entry).unwrap());
        }
        // Loss markers can be flushed either before or after queued events.
        rows.sort_by_key(|line| line.contains("\"type\":\"dropped\""));
        for line in &mut rows {
            let mut entry: serde_json::Value = serde_json::from_str(line).unwrap();
            entry.as_object_mut().unwrap().remove("sequence");
            if let Some(event) = entry
                .get_mut("event")
                .and_then(serde_json::Value::as_object_mut)
            {
                event.remove("sequence");
            }
            *line = entry.to_string();
        }
        insta::assert_snapshot!("live_native_jsonl", rows.join("\n"));
    }
}
