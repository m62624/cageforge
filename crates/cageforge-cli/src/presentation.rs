// SPDX-License-Identifier: Apache-2.0

//! Presentation of Cageforge-owned messages. The child's standard streams are
//! inherited directly and never pass through this module.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use anstream::{AutoStream, ColorChoice};
use cageforge::{DiagnosticReport, DiagnosticTrace, TraceEventKind, TraceOperation, TraceOutcome};

use crate::{CLI_NAME, Cli, ColorMode, DiagnosticFormat, TraceDetail};

pub(crate) struct Presentation {
    #[cfg(target_os = "windows")]
    acl_warning: crate::AclWarning,
    journal: Option<cageforge::TraceJournal>,
    options: PresentationOptions,
    file: Option<File>,
    file_failed: bool,
}

pub(crate) struct PresentationOptions {
    log: Option<PathBuf>,
    pub(crate) format: DiagnosticFormat,
    pub(crate) color: ColorMode,
    pub(crate) file: Option<PathBuf>,
    pub(crate) trace: Option<TraceDetail>,
}

#[derive(Clone, Copy)]
pub(crate) enum MessageStyle {
    Info,
    Warning,
    #[cfg(feature = "config")]
    Attention,
    Error,
    Success,
}

impl Presentation {
    pub(crate) fn new(options: PresentationOptions) -> Self {
        let journal =
            options
                .log
                .as_deref()
                .and_then(|path| match cageforge::TraceJournal::open(path) {
                    Ok(journal) => Some(journal),
                    Err(err) => {
                        let _ = writeln!(
                            io::stderr(),
                            "{CLI_NAME}: warning: could not open diagnostic log {path:?}: {err}"
                        );
                        None
                    }
                });
        Self {
            #[cfg(target_os = "windows")]
            acl_warning: crate::AclWarning::Auto,
            journal,
            options,
            file: None,
            file_failed: false,
        }
    }

    pub(crate) fn for_cli(cli: &Cli) -> Self {
        let presentation = Self::new(PresentationOptions {
            format: cli.diagnostic_format,
            color: cli.color,
            file: cli.diagnostic_file.clone(),
            trace: cli.diagnostic_trace,
            log: cli.diagnostic_log.clone(),
        });
        #[cfg(target_os = "windows")]
        let presentation = {
            let mut configured = presentation;
            configured.acl_warning = cli.acl_warning;
            configured
        };
        presentation
    }

    pub(crate) fn recorder(&self) -> Option<cageforge::DiagnosticTraceRecorder> {
        if !self.trace_enabled() && self.journal.is_none() {
            return None;
        }
        let recorder = cageforge::DiagnosticTraceRecorder::new(Default::default());
        Some(match &self.journal {
            Some(log) => recorder.with_sink(log.sink()),
            None => recorder,
        })
    }

    pub(crate) fn is_human(&self) -> bool {
        self.options.format == DiagnosticFormat::Human
    }

    pub(crate) fn trace_enabled(&self) -> bool {
        self.options.trace.is_some()
    }

    pub(crate) fn report(
        &mut self,
        mut report: DiagnosticReport,
        untraced_text: Option<String>,
        action_hint: bool,
    ) {
        match self.options.format {
            DiagnosticFormat::Human => {
                let hint = if action_hint {
                    report.hint.take()
                } else {
                    None
                };
                let mut text = match report.trace.take() {
                    Some(trace) if self.options.trace == Some(TraceDetail::Full) => {
                        format!("{}\n\n{}", report.render_human(), styled_trace(&trace))
                    }
                    Some(trace) => {
                        let mut text = format!(
                            "{}\n  stages: {}",
                            report.render_human_summary(),
                            failure_stages(&trace)
                        );
                        if let Some(scope) = trace.file_open_limitation {
                            text.push_str("\n  trace coverage: ");
                            text.push_str(scope);
                        }
                        text
                    }
                    None => untraced_text.unwrap_or_else(|| report.render_human()),
                };
                if let Some(hint) = hint {
                    text.push_str("\n\n");
                    text.push_str(&hint);
                }
                self.diagnostic(&format!(
                    "{} {text}",
                    MessageStyle::Error.paint(&format!("{CLI_NAME}:"))
                ));
            }
            DiagnosticFormat::Json => {
                if let Ok(json) = report.to_json() {
                    self.diagnostic(&json);
                }
            }
        }
    }

    pub(crate) fn trace(&mut self, trace: &DiagnosticTrace) {
        match self.options.format {
            DiagnosticFormat::Human if self.options.trace == Some(TraceDetail::Full) => {
                self.diagnostic(&styled_trace(trace));
            }
            DiagnosticFormat::Human => {}
            DiagnosticFormat::Json => {
                if let Ok(json) = trace.to_json() {
                    self.diagnostic(&json);
                }
            }
        }
    }

    #[cfg(any(
        windows,
        all(feature = "config", any(target_os = "linux", target_os = "macos"))
    ))]
    pub(crate) fn launch_warning(&mut self, warning: &cageforge::LaunchWarning) {
        #[cfg(target_os = "windows")]
        if warning.code == cageforge::WindowsBackend::LEGACY_ACL_WARNING.code {
            match self.acl_warning {
                crate::AclWarning::Never => return,
                crate::AclWarning::Auto => {
                    if self.is_human()
                        && (self.options.file.is_some() || !io::stderr().is_terminal())
                    {
                        return;
                    }
                    self.acl_warning = crate::AclWarning::Never;
                }
                crate::AclWarning::Always => {}
            }
        }
        self.warning(warning.code, warning.message);
    }

    #[cfg(any(
        target_os = "windows",
        all(feature = "config", any(target_os = "linux", target_os = "macos"))
    ))]
    pub(crate) fn warning(&mut self, code: &str, message: &str) {
        let text = match self.options.format {
            DiagnosticFormat::Human => {
                format!("{} {}", MessageStyle::Warning.paint("warning:"), message)
            }
            DiagnosticFormat::Json => serde_json::json!({
                "severity": "warning", "code": code, "message": message
            })
            .to_string(),
        };
        self.diagnostic(&text);
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn acl_warnings_disabled(&self) -> bool {
        matches!(self.acl_warning, crate::AclWarning::Never)
    }

    // Interactive prompts stay on the terminal even with a diagnostic file.
    #[cfg(feature = "config")]
    pub(crate) fn terminal_stderr(&self) -> AutoStream<io::Stderr> {
        let stderr = io::stderr();
        let choice = self.color_choice(stderr.is_terminal());
        AutoStream::new(stderr, choice)
    }

    pub(crate) fn terminal_stdout(&self) -> AutoStream<io::Stdout> {
        let stdout = io::stdout();
        let choice = self.color_choice(stdout.is_terminal());
        AutoStream::new(stdout, choice)
    }

    fn color_choice(&self, terminal: bool) -> ColorChoice {
        if self.options.format == DiagnosticFormat::Json {
            return ColorChoice::Never;
        }
        match self.options.color {
            ColorMode::Always => ColorChoice::Always,
            ColorMode::Never => ColorChoice::Never,
            ColorMode::Auto if terminal && std::env::var_os("NO_COLOR").is_none() => {
                ColorChoice::Auto
            }
            ColorMode::Auto => ColorChoice::Never,
        }
    }

    fn diagnostic(&mut self, text: &str) {
        if self.options.file.is_some() {
            if self.file_failed {
                return;
            }
            let result = self.write_file(text);
            if let Err(error) = result {
                self.file_failed = true;
                // A diagnostic sink failure must not change the workload result.
                let stderr = io::stderr();
                let choice = self.color_choice(stderr.is_terminal());
                let _ = writeln!(
                    AutoStream::new(stderr, choice),
                    "{} could not write diagnostic file {:?}: {error}",
                    MessageStyle::Warning.paint(&format!("{CLI_NAME}: warning:")),
                    self.options.file.as_ref().expect("diagnostic path")
                );
            }
        } else {
            let stderr = io::stderr();
            let choice = self.color_choice(stderr.is_terminal());
            let _ = writeln!(AutoStream::new(stderr, choice), "{text}");
        }
    }

    fn write_file(&mut self, text: &str) -> io::Result<()> {
        let file = match &mut self.file {
            Some(file) => file,
            slot @ None => slot.insert(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(self.options.file.as_ref().expect("diagnostic path"))?,
            ),
        };
        // Files and structured diagnostics are always plain, even with --color always.
        // Human rendering only contains escaped values and our own style sequences.
        if self.options.format == DiagnosticFormat::Human {
            writeln!(anstream::StripStream::new(file), "{text}")
        } else {
            writeln!(file, "{text}")
        }
    }
}

impl Drop for Presentation {
    fn drop(&mut self) {
        if let Some(journal) = self.journal.take()
            && let Err(error) = journal.finish()
        {
            let _ = writeln!(
                io::stderr(),
                "{CLI_NAME}: warning: diagnostic log write failed: {error}"
            );
        }
    }
}

impl PresentationOptions {
    // Recover valid global presentation selections even if Clap rejects another
    // argument. Never interpret the child's explicit argv as CLI options.
    pub(crate) fn requested(arguments: &[OsString]) -> Self {
        let mut options = Self {
            format: DiagnosticFormat::Human,
            color: ColorMode::Auto,
            file: None,
            trace: None,
            log: None,
        };
        let mut arguments = arguments.iter().skip(1).peekable();
        while let Some(argument) = arguments.next() {
            if argument == "--" {
                break;
            }
            if argument == "--diagnostic-trace" || argument == "--diagnostic-trace=compact" {
                options.trace = Some(TraceDetail::Compact);
                continue;
            }
            if argument == "--diagnostic-trace=full" {
                options.trace = Some(TraceDetail::Full);
                continue;
            }
            let Some(arg) = argument.to_str() else {
                continue;
            };
            let (name, inline) = arg
                .split_once('=')
                .map_or((arg, None), |(n, v)| (n, Some(v)));
            if !matches!(
                name,
                "--diagnostic-format" | "--diagnostic-file" | "--diagnostic-log" | "--color"
            ) {
                continue;
            }
            let value = inline.map(OsString::from).or_else(|| {
                if arguments
                    .peek()
                    .is_some_and(|next| !next.as_encoded_bytes().starts_with(b"-"))
                {
                    arguments.next().cloned()
                } else {
                    None
                }
            });
            let Some(value) = value else { continue };
            match name {
                "--diagnostic-format" => match value.to_str() {
                    Some("human") => options.format = DiagnosticFormat::Human,
                    Some("json") => options.format = DiagnosticFormat::Json,
                    _ => {}
                },
                "--color" => match value.to_str() {
                    Some("auto") => options.color = ColorMode::Auto,
                    Some("always") => options.color = ColorMode::Always,
                    Some("never") => options.color = ColorMode::Never,
                    _ => {}
                },
                "--diagnostic-log" if !value.is_empty() => options.log = Some(value.into()),
                "--diagnostic-file" if !value.is_empty() => options.file = Some(value.into()),
                _ => {}
            }
        }
        options
    }
}

impl MessageStyle {
    pub(crate) fn paint(self, label: &str) -> String {
        let code = match self {
            Self::Info => "36",
            Self::Warning => "38;5;214",
            #[cfg(feature = "config")]
            Self::Attention => "33",
            Self::Error => "31",
            Self::Success => "32",
        };
        format!("\x1b[{code}m{label}\x1b[0m")
    }
}

// Show the last two completed lifecycle steps and the first failing step.
// Later failures propagate through enclosing operations. Audit observations
// and the synthetic report event do not describe a failing lifecycle step.
fn failure_stages(trace: &DiagnosticTrace) -> String {
    let mut stages = std::collections::VecDeque::with_capacity(3);
    for event in &trace.events {
        if event.operation.kind() != TraceEventKind::Lifecycle
            || matches!(
                event.operation,
                TraceOperation::ReportFailure { .. }
                    | TraceOperation::WorkloadExit(_)
                    | TraceOperation::WorkloadTerminated
            )
        {
            continue;
        }
        match event.outcome {
            TraceOutcome::Started => {}
            TraceOutcome::Completed => {
                if stages.len() == 2 {
                    stages.pop_front();
                }
                stages.push_back(event.operation.label().to_owned());
            }
            TraceOutcome::Failed => {
                stages.push_back(format!(
                    "{} {}",
                    event.operation.label(),
                    MessageStyle::Error.paint("failed")
                ));
                break;
            }
        }
    }
    if trace.dropped_events > 0 {
        stages.push_back(format!("{} events omitted", trace.dropped_events));
    }
    if stages.is_empty() {
        return "no lifecycle stages recorded".to_owned();
    }
    stages.make_contiguous().join(" → ")
}

// Decorate the renderer's own event labels, not child output or free-form
// report text. Use the typed outcome rather than inferring success from text.
fn styled_trace(trace: &DiagnosticTrace) -> String {
    let plain = trace.render_human();
    let mut lines = plain.lines();
    let mut styled = MessageStyle::Info.paint(lines.next().unwrap_or_default());
    let mut events = trace.events.iter().peekable();
    for line in lines {
        styled.push('\n');
        if let Some(event) = events.peek()
            && line.starts_with(&format!("  {}. ", event.sequence))
            && let Some((prefix, body)) = line.split_once(": ")
            && let Some((status, details)) = body.split_once(" (")
        {
            let style = match event.outcome {
                TraceOutcome::Started => MessageStyle::Info,
                TraceOutcome::Completed => {
                    if matches!(event.operation, TraceOperation::WorkloadTerminated)
                        || matches!(event.operation, TraceOperation::WorkloadExit(status) if status.is_unsuccessful())
                    {
                        MessageStyle::Warning
                    } else {
                        MessageStyle::Success
                    }
                }
                TraceOutcome::Failed => MessageStyle::Error,
            };
            styled.push_str(&format!("{prefix}: {} ({details}", style.paint(status)));
            events.next();
        } else if line == "  Trace truncated by the configured event budget." {
            styled.push_str(&MessageStyle::Warning.paint(line));
        } else {
            styled.push_str(line);
        }
    }
    styled
}

#[cfg(all(
    test,
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod tests {
    use super::*;

    use crate::{CliError, helper_advice::Action};
    use cageforge::HelperError;

    #[test]
    fn guidance_only_offers_available_repair_sources() {
        let error = CliError::Helpers(HelperError::Untrusted);
        let hint = |action: Action, source| {
            action
                .hint(&error, &mut error.diagnostic_report(), source)
                .unwrap()
        };
        let download = Some("cageforge-cli helpers download");
        assert!(hint(Action::Default, download).ends_with("helpers download --replace"));
        for text in [
            hint(Action::Default, None),
            hint(Action::Prepare, download),
            hint(Action::Explicit, download),
        ] {
            assert!(!text.contains("--replace"), "{text}");
            assert!(!text.contains("download"), "{text}");
        }
    }

    #[test]
    fn helper_conflict_has_one_action_in_both_formats() {
        let conflict = HelperError::Conflict("helpers".into());
        assert!(!conflict.to_string().contains("--replace"));
        let error = CliError::Helpers(conflict);
        assert_eq!(error.exit_code(), 2);
        for action in [Action::Default, Action::Explicit, Action::Prepare] {
            let mut report = error.diagnostic_report();
            let display =
                action.advise(&error, &mut report, Some("cageforge-cli helpers embedded"));
            let hint = report.hint.as_deref().unwrap();
            assert_eq!(
                hint.contains("--replace"),
                matches!(action, Action::Default)
            );
            for format in [DiagnosticFormat::Human, DiagnosticFormat::Json] {
                let directory = tempfile::tempdir().unwrap();
                let file = directory.path().join("report");
                let mut presentation = Presentation::new(PresentationOptions {
                    format,
                    color: ColorMode::Never,
                    file: Some(file.clone()),
                    log: None,
                    trace: None,
                });
                presentation.report(report.clone(), None, display);
                drop(presentation);
                let text = std::fs::read_to_string(file).unwrap();
                match format {
                    DiagnosticFormat::Human => assert_eq!(text.matches(hint).count(), 1),
                    DiagnosticFormat::Json => {
                        assert!(!text.contains('\x1b'));
                        let data: serde_json::Value = serde_json::from_str(&text).unwrap();
                        assert_eq!(data["code"], "helper_conflict");
                        assert_eq!(data["hint"], hint);
                        assert_eq!(data["message"], report.message);
                    }
                }
            }
        }
    }

    #[test]
    fn helper_guidance_follows_the_diagnostic_and_trace() {
        let checksum = CliError::Helpers(HelperError::Checksum("launcher".into()));
        let missing = CliError::Helpers(HelperError::Missing("helpers".into(), String::new()));
        let version = CliError::Helpers(HelperError::Version("0.1.0".into()));
        let target = CliError::Helpers(HelperError::Target("other-arch".into()));
        let unsafe_path = CliError::Helpers(HelperError::Unsafe("helpers".into()));
        for (name, action, error, trace) in [
            ("helpers_missing", Action::Default, &missing, None),
            ("helpers_checksum", Action::Default, &checksum, None),
            (
                "helpers_checksum_compact",
                Action::Default,
                &checksum,
                Some(TraceDetail::Compact),
            ),
            (
                "helpers_checksum_full",
                Action::Default,
                &checksum,
                Some(TraceDetail::Full),
            ),
            ("helpers_explicit", Action::Explicit, &checksum, None),
            ("helpers_version", Action::Default, &version, None),
            ("helpers_target", Action::Default, &target, None),
            ("helpers_unsafe", Action::Default, &unsafe_path, None),
        ] {
            snapshot_guidance(name, action, error, trace);
        }
    }

    // Exercise the renderer without uninstalling the machine's Windows setup.
    #[cfg(target_os = "windows")]
    #[test]
    fn uninstall_guidance_follows_the_diagnostic_and_trace() {
        use cageforge::WindowsSetupError;
        let untrusted =
            CliError::WindowsSetup(WindowsSetupError::NativeHelpers(HelperError::Untrusted));
        let cleanup = CliError::WindowsSetup(WindowsSetupError::UninstallFilesystemCleanup {
            source: Box::new(io::Error::other("fixture")),
        });
        for (name, error, trace) in [
            ("uninstall_filesystem", &cleanup, None),
            ("uninstall_helpers", &untrusted, None),
            (
                "uninstall_helpers_compact",
                &untrusted,
                Some(TraceDetail::Compact),
            ),
            (
                "uninstall_helpers_full",
                &untrusted,
                Some(TraceDetail::Full),
            ),
        ] {
            snapshot_guidance(name, Action::Uninstall, error, trace);
        }
        snapshot_guidance("setup_installed_helpers", Action::Default, &untrusted, None);
    }

    fn snapshot_guidance(name: &str, action: Action, error: &CliError, trace: Option<TraceDetail>) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(name);
        let mut presentation = Presentation::new(PresentationOptions {
            format: DiagnosticFormat::Human,
            color: ColorMode::Never,
            file: Some(path.clone()),
            log: None,
            trace,
        });
        let mut report = error.diagnostic_report();
        if let Some(mut recorder) = presentation.recorder() {
            recorder.record(TraceOperation::ParseArguments, TraceOutcome::Started);
            recorder.record(TraceOperation::ParseArguments, TraceOutcome::Completed);
            recorder.record(TraceOperation::Setup, TraceOutcome::Started);
            recorder.record(TraceOperation::Setup, TraceOutcome::Failed);
            recorder.record_failure(&report);
            let mut trace = recorder.finish();
            // Execution IDs depend on which tests ran first.
            trace.execution_id = 1;
            report = report.with_trace(trace);
        }
        let hint = action.advise(error, &mut report, Some("cageforge-cli helpers embedded"));
        presentation.report(report, None, hint);
        let rendered = std::fs::read_to_string(path).unwrap();
        insta::assert_snapshot!(name, rendered);
    }

    #[test]
    fn unsuccessful_workload_keeps_the_original_trace_color() {
        let mut recorder = cageforge::DiagnosticTraceRecorder::new(Default::default());
        recorder.record(
            TraceOperation::WorkloadExit(cageforge::TraceExit::Code { exit_code: 1 }),
            TraceOutcome::Completed,
        );
        let trace = styled_trace(&recorder.finish());
        assert!(trace.contains("\x1b[38;5;214mcompleted\x1b[0m"), "{trace}");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn acl_preference_only_filters_the_performance_advisory() {
        use crate::AclWarning;
        let directory = tempfile::tempdir().unwrap();
        for (mode, format, count) in [
            (AclWarning::Auto, DiagnosticFormat::Human, 0),
            (AclWarning::Auto, DiagnosticFormat::Json, 1),
            (AclWarning::Always, DiagnosticFormat::Human, 2),
            (AclWarning::Never, DiagnosticFormat::Json, 0),
        ] {
            let path = directory.path().join(format!("{mode:?}-{format:?}"));
            let mut reporter = Presentation::new(PresentationOptions {
                format,
                color: ColorMode::Never,
                file: Some(path.clone()),
                log: None,
                trace: None,
            });
            reporter.acl_warning = mode;
            for _ in 0..2 {
                reporter.launch_warning(&cageforge::WindowsBackend::LEGACY_ACL_WARNING);
            }
            reporter.launch_warning(&cageforge::LaunchWarning {
                code: "unrelated",
                message: "Independent warning.",
            });
            drop(reporter);
            let text = std::fs::read_to_string(path).unwrap();
            assert_eq!(text.matches("Cageforge ACL backend").count(), count);
            assert_eq!(text.matches("Independent warning.").count(), 1);
            if mode == AclWarning::Always {
                insta::assert_snapshot!("legacy_windows_acl", text);
            }
            if format == DiagnosticFormat::Json {
                for line in text.lines() {
                    let data: serde_json::Value = serde_json::from_str(line).unwrap();
                    assert_eq!(data["severity"], "warning");
                    assert!(matches!(
                        data["code"].as_str(),
                        Some("windows_legacy_acl" | "unrelated")
                    ));
                }
            }
        }
    }

    #[test]
    fn launch_warning_respects_the_selected_diagnostic_format() {
        let warning = cageforge::LaunchWarning {
            code: "fixture_warning",
            message: "Prepared with a warning.",
        };
        let directory = tempfile::tempdir().unwrap();
        for format in [DiagnosticFormat::Human, DiagnosticFormat::Json] {
            let path = directory.path().join(format!("{format:?}"));
            let mut presentation = Presentation::new(PresentationOptions {
                format,
                color: ColorMode::Always,
                file: Some(path.clone()),
                log: None,
                trace: None,
            });
            presentation.launch_warning(&warning);
            let text = std::fs::read_to_string(path).unwrap();
            match format {
                DiagnosticFormat::Human => {
                    assert_eq!(text.trim_end(), "warning: Prepared with a warning.")
                }
                DiagnosticFormat::Json => assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&text).unwrap(),
                    serde_json::json!({"severity":"warning", "code":warning.code, "message":warning.message})
                ),
            }
        }
    }
}
