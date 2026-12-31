// SPDX-License-Identifier: Apache-2.0

//! Display Windows cleanup events without polling or a background thread.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use crate::CLI_NAME;
use crate::presentation::MessageStyle;

pub(super) struct Progress<W> {
    out: W,
    last: Option<(Instant, u64, u64)>,
    width: usize,
}

impl<W: Write> Progress<W> {
    pub(super) fn new(human: bool, stdout_tty: bool, stderr_tty: bool, out: W) -> Option<Self> {
        (human && stdout_tty && stderr_tty).then_some(Self {
            out,
            last: None,
            width: 0,
        })
    }

    // The backend emits events only for ACL or saved recovery work. Each
    // journal can have its own total. The final report confirms removal.
    pub(super) fn update(&mut self, completed: u64, total: u64, now: Instant) {
        if let Some((last, done, count)) = self.last
            && ((done, count) == (completed, total)
                || now.duration_since(last) < Duration::from_millis(500))
        {
            return;
        }
        self.last = Some((now, completed, total));
        let line = if total == 0 {
            "Restoring permissions...".to_owned()
        } else {
            let percent = if completed < total {
                let count = u128::from(total);
                ((u128::from(completed) * 100 + count / 2) / count).min(99)
            } else {
                100
            };
            format!("Restoring permissions  {completed} / {total}  ({percent}%)")
        };
        // Clear the previous count when the next journal is shorter.
        let _ = write!(self.out, "\r{line:width$}", width = self.width);
        let _ = self.out.flush();
        self.width = line.len();
    }

    pub(super) fn finish(mut self) {
        if self.last.is_some() {
            let _ = writeln!(self.out);
            let _ = self.out.flush();
        }
    }
}

fn cleanup_counts(restored: u64, unresolved: u64, human: bool) -> String {
    let mut text = format!("  Cleanup records resolved  {restored}");
    if unresolved != 0 {
        let label = MessageStyle::Warning.paint("Cleanup records pending");
        text.push_str(&format!("\n  {label}   {unresolved}"));
        if human {
            text.push_str(&format!(
                "\nRetry when the original files are available\n  {CLI_NAME} setup prune --recovery\n\
                 Preview discarding the saved records\n  {CLI_NAME} setup prune --discard-recovery --dry-run\n\
                 Discarding leaves permissions unchanged and permanently prevents recovery."
            ));
        }
    }
    text
}

pub(super) fn recovery_report(
    processed: u64,
    pending: u64,
    discard: bool,
    dry_run: bool,
    human: bool,
) -> String {
    if discard {
        let (action, count) = if dry_run {
            ("to discard", pending)
        } else {
            ("discarded", processed)
        };
        format!(
            "Recovery records {action}  {count}\nDiscarding records is permanent. It does not restore permissions or change project files."
        )
    } else if dry_run {
        format!("Recovery records to retry  {pending}")
    } else {
        cleanup_counts(processed, pending, human)
    }
}

pub(super) fn report(
    out: &mut impl Write,
    restored: u64,
    unresolved: u64,
    human: bool,
    hint: Option<&str>,
) -> io::Result<()> {
    let mut text = MessageStyle::Success.paint("Windows Cageforge setup was removed");
    if restored != 0 || unresolved != 0 {
        text.push('\n');
        text.push_str(&cleanup_counts(restored, unresolved, human));
    }

    if human && let Some(hint) = hint {
        text.push('\n');
        text.push_str(hint);
    }

    // A reader can disappear during a long cleanup. Only a broken pipe
    // after successful setup removal is safe to ignore.
    match writeln!(out, "{text}") {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_requires_a_human_terminal_and_an_acl_event() {
        for human in [true, false] {
            for stdout in [true, false] {
                for stderr in [true, false] {
                    let mut out = Vec::new();
                    let progress = Progress::new(human, stdout, stderr, &mut out);
                    assert_eq!(progress.is_some(), human && stdout && stderr);
                    // MXC-only setup has no ACL events.
                    if let Some(progress) = progress {
                        progress.finish();
                    }
                    assert!(out.is_empty());
                }
            }
        }
    }

    #[test]
    fn progress_is_immediate_then_throttled_even_for_many_events() {
        let mut out = io::BufWriter::new(Vec::new());
        let now = Instant::now();
        let mut progress = Progress::new(true, true, true, &mut out).unwrap();
        progress.update(0, 0, now);
        assert_eq!(progress.out.get_ref(), b"\rRestoring permissions...");
        for n in 0..100_000 {
            progress.update(n, 100_000, now + Duration::from_millis(499));
        }
        progress.update(17_151, 49_379, now + Duration::from_millis(500));
        progress.update(17_151, 49_379, now + Duration::from_secs(1));
        progress.update(1, 2, now + Duration::from_secs(1));
        progress.finish();
        let text = std::str::from_utf8(out.get_ref()).unwrap();
        assert_eq!(
            text,
            "\rRestoring permissions...\rRestoring permissions  17151 / 49379  (35%)\rRestoring permissions  1 / 2  (50%)        \n"
        );
    }

    #[test]
    fn removal_reports_pending_work_only_when_needed() {
        let render = |restored, unresolved, human| {
            let mut out = Vec::new();
            report(
                &mut anstream::StripStream::new(&mut out),
                restored,
                unresolved,
                human,
                None,
            )
            .unwrap();
            String::from_utf8(out).unwrap()
        };
        insta::assert_snapshot!("uninstall_empty", render(0, 0, true));
        insta::assert_snapshot!("uninstall_complete", render(30, 0, true));
        insta::assert_snapshot!("uninstall_pending", render(28, 2, true));
        let machine = render(0, 2, false);
        assert!(machine.contains("Cleanup records pending"));
        assert!(!machine.contains("setup prune"));
    }

    #[test]
    fn recovery_previews_count_records_without_claiming_changes() {
        let render = |processed, pending, discard, dry_run| {
            let text = recovery_report(processed, pending, discard, dry_run, true);
            assert!(!text.contains("setup uninstall"));
            let mut out = Vec::new();
            write!(anstream::StripStream::new(&mut out), "{text}").unwrap();
            String::from_utf8(out).unwrap()
        };
        insta::assert_snapshot!("recovery_preview", render(0, 20, false, true));
        insta::assert_snapshot!("recovery_retry", render(18, 2, false, false));
        insta::assert_snapshot!("discard_preview", render(0, 2, true, true));
        insta::assert_snapshot!("discard_complete", render(2, 0, true, false));
        assert!(!render(2, 0, false, false).contains("pending"));
    }

    #[test]
    fn uninstall_success_ignores_only_a_closed_reader() {
        struct FailedOutput(io::ErrorKind);

        impl Write for FailedOutput {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(self.0.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for pending in [0, 1] {
            report(
                &mut FailedOutput(io::ErrorKind::BrokenPipe),
                1,
                pending,
                true,
                Some("CLI remains installed."),
            )
            .unwrap();
            let error = report(
                &mut FailedOutput(io::ErrorKind::PermissionDenied),
                1,
                pending,
                true,
                Some("CLI remains installed."),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }
}
