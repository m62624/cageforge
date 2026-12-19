// SPDX-License-Identifier: Apache-2.0

//! Opt-in observation through the host's unprivileged unified log. Seatbelt
//! adds the per-launch message to denials from the inherited profile, including
//! those of descendants that exit before a process-tree sampler could see them.

use std::io::{self, BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};

use cageforge_backend_api::{
    DiagnosticTrace, DiagnosticTraceOptions, DiagnosticTraceRecorder, MacosSandboxAction,
    TraceOperation, TraceOutcome, TraceSink,
};

const MAX_LOG_LINE: usize = 64 * 1024;

pub(crate) struct Collector {
    tag: Option<u128>,
    stopping: Arc<AtomicBool>,
    stream: Option<(Child, JoinHandle<DiagnosticTrace>)>,
    report: Option<DiagnosticTrace>,
    sink: Option<Arc<dyn TraceSink>>,
}

#[derive(serde::Deserialize)]
struct Entry {
    #[serde(rename = "eventMessage")]
    message: String,
}

#[derive(Debug, PartialEq, Eq)]
enum LogLine {
    End,
    Record,
    Dropped,
}

impl Collector {
    pub(crate) fn start(sink: Option<Arc<dyn TraceSink>>) -> Self {
        let mut collector = Self {
            tag: None,
            stopping: Arc::default(),
            stream: None,
            report: None,
            sink,
        };
        let mut bytes = [0; 16];
        if let Ok(tag) = getrandom::fill(&mut bytes).map(|()| u128::from_ne_bytes(bytes))
            && let Ok(stream) = open_stream(tag, collector.sink.clone(), collector.stopping.clone())
        {
            collector.tag = Some(tag);
            collector.stream = Some(stream);
        } else {
            collector.unavailable();
        }
        collector
    }

    pub(crate) fn tag(&self) -> Option<u128> {
        self.tag
    }

    fn unavailable(&mut self) {
        let mut recorder = recorder(self.sink.clone());
        recorder.record(
            TraceOperation::MacosSandboxLogUnavailable,
            TraceOutcome::Failed,
        );
        self.report = Some(recorder.finish());
    }

    pub(crate) fn finish(&mut self) {
        let Some((mut log, reader)) = self.stream.take() else {
            return;
        };
        if matches!(log.try_wait(), Ok(None)) {
            self.stopping.store(true, Ordering::Release);
            let _ = log.kill();
        }
        let _ = log.wait();
        match reader.join() {
            Ok(report) => self.report = Some(report),
            Err(_) => self.unavailable(),
        }
    }

    pub(crate) fn report(&self, out: &mut DiagnosticTraceRecorder) {
        if let Some(report) = &self.report {
            let merge = |r: &mut DiagnosticTraceRecorder| {
                for event in &report.events {
                    r.record(event.operation.clone(), event.outcome);
                }
                r.record_summary_drops(report.dropped_events);
            };
            if self.sink.is_some() {
                out.summary_only(merge);
            } else {
                merge(out);
            }
        }
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.finish();
    }
}

fn recorder(sink: Option<Arc<dyn TraceSink>>) -> DiagnosticTraceRecorder {
    let recorder = DiagnosticTraceRecorder::new(DiagnosticTraceOptions::default());
    match sink {
        Some(sink) => recorder.with_sink(sink),
        None => recorder,
    }
}

fn open_stream(
    tag: u128,
    sink: Option<Arc<dyn TraceSink>>,
    stopping: Arc<AtomicBool>,
) -> io::Result<(Child, JoinHandle<DiagnosticTrace>)> {
    let marker = format!("cageforge-{tag:032x}");
    let predicate = format!(
        r#"((processID == 0 AND senderImagePath CONTAINS "/Sandbox") OR processImagePath == "/usr/libexec/sandboxd") AND eventMessage ENDSWITH "{marker}""#
    );
    let mut log = Command::new("/usr/bin/log")
        .args(["stream", "--style", "ndjson", "--predicate", &predicate])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let reader = log
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing log stdout"))
        .and_then(|stdout| {
            thread::Builder::new()
                .name("cageforge-seatbelt-log".into())
                .spawn(move || {
                    let mut record = recorder(sink);
                    let mut input = BufReader::new(stdout);
                    let mut line = Vec::new();
                    loop {
                        match next_line(&mut input, &mut line) {
                            Ok(LogLine::End) if stopping.load(Ordering::Acquire) => break,
                            Ok(LogLine::Dropped) => {
                                record.record_summary_drops(1);
                                if let Some(sink) = record.sink() {
                                    sink.dropped(1);
                                }
                            }
                            Ok(LogLine::Record) => {
                                if let Ok(entry) = serde_json::from_slice::<Entry>(&line)
                                    && let Some(event) = denial(&entry.message, &marker)
                                {
                                    record.record(event, TraceOutcome::Failed);
                                }
                            }
                            Ok(LogLine::End) | Err(_) => {
                                record.record(
                                    TraceOperation::MacosSandboxLogUnavailable,
                                    TraceOutcome::Failed,
                                );
                                break;
                            }
                        }
                    }
                    record.finish()
                })
        });
    match reader {
        Ok(reader) => Ok((log, reader)),
        Err(err) => {
            let _ = log.kill();
            let _ = log.wait();
            Err(err)
        }
    }
}

// Limit the NDJSON buffer even if the log emits an unusually long record.
fn next_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<LogLine> {
    line.clear();
    let n = input
        .by_ref()
        .take((MAX_LOG_LINE + 1) as u64)
        .read_until(b'\n', line)?;
    if n == 0 {
        return Ok(LogLine::End);
    }
    if n > MAX_LOG_LINE || !line.ends_with(b"\n") {
        if !line.ends_with(b"\n") {
            input.skip_until(b'\n')?;
        }
        return Ok(LogLine::Dropped);
    }
    Ok(LogLine::Record)
}

fn denial(message: &str, marker: &str) -> Option<TraceOperation> {
    // The profile message is a separate line. A path ending in another run's
    // tag must never be interpreted as a report for that run.
    let (body, tag) = message.trim_end().rsplit_once('\n')?;
    if tag != marker {
        return None;
    }
    let line = body.lines().next()?.strip_prefix("Sandbox: ")?;
    let (subject, detail) = line.split_once(") deny(")?;
    let (_, pid) = subject.rsplit_once('(')?;
    let pid: u32 = pid.parse().ok().filter(|p| *p != 0)?;
    let (_, operation) = detail.split_once(") ")?;
    let (action, target) = operation.split_once(' ').unwrap_or((operation, ""));
    if !action.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
        return None;
    }
    let action = if action.starts_with("file-") {
        MacosSandboxAction::File(action.to_owned())
    } else if action.starts_with("network-") {
        MacosSandboxAction::Network(action.to_owned())
    } else {
        return None;
    };
    let target = target.trim();
    Some(TraceOperation::MacosSandboxDenial {
        pid,
        action,
        target: (!target.is_empty() && target != "<private>").then(|| target.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_matching_profile_reports_a_file_or_socket() {
        let msg = "Sandbox: a(b)(123) deny(1) file-read-data /a b\nfixture-a";
        assert!(
            matches!(denial(msg, "fixture-a"), Some(TraceOperation::MacosSandboxDenial {pid:123, target: Some(path), ..}) if path == "/a b")
        );
        assert!(denial(msg, "fixture-b").is_none());
        assert!(
            denial(
                "Sandbox: a(123) deny(1) file-read-data /tmp/fixture-a",
                "fixture-a"
            )
            .is_none()
        );
        assert!(matches!(
            denial(
                "Sandbox: net(321) deny(1) network-outbound <private>\nfixture-b",
                "fixture-b"
            ),
            Some(TraceOperation::MacosSandboxDenial {
                target: None,
                action: MacosSandboxAction::Network(_),
                ..
            })
        ));
    }

    #[test]
    fn oversized_record_does_not_hide_the_following_line() {
        let data = [vec![b'x'; MAX_LOG_LINE + 1], b"\nok\n".to_vec()].concat();
        let mut input = BufReader::with_capacity(256, &data[..]);
        let mut line = Vec::new();
        assert_eq!(next_line(&mut input, &mut line).unwrap(), LogLine::Dropped);
        assert_eq!(next_line(&mut input, &mut line).unwrap(), LogLine::Record);
        assert_eq!(line, b"ok\n");
    }
}
