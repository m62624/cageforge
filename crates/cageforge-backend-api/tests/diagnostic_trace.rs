// SPDX-License-Identifier: Apache-2.0

//! Portable recorder contracts; these are not native enforcement tests.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

use cageforge_backend_api::{
    ChildCompletion, DiagnosticCategory, DiagnosticDecisionSource, DiagnosticReport,
    DiagnosticStage, DiagnosticTraceOptions, DiagnosticTraceRecorder, TraceAttribution,
    TraceCollectorAvailability, TraceOperation, TraceOutcome,
};

struct BrokenSink;

impl io::Write for BrokenSink {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "sink unavailable",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn observation_preserves_original_result_and_does_not_repeat_the_action() {
    let calls = AtomicUsize::new(0);
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    let result = recorder.observe(TraceOperation::RunCommand, || {
        calls.fetch_add(1, Ordering::Relaxed);
        Err::<(), _>("private error payload")
    });
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(result, Err("private error payload"));
    let trace = recorder.finish();
    assert_eq!(trace.events.len(), 2);
    assert_eq!(trace.events[1].outcome, TraceOutcome::Failed);
    assert_eq!(trace.events[1].attribution, TraceAttribution::Observation);
    assert_eq!(
        trace.collectors.native_operations,
        TraceCollectorAvailability::Unavailable
    );
    assert!(!trace.to_json().unwrap().contains("private error payload"));
}

#[test]
fn counts_and_bytes_are_independently_bounded() {
    for (options, retained) in [
        (DiagnosticTraceOptions::new(1, usize::MAX), 1),
        (DiagnosticTraceOptions::new(usize::MAX, 0), 0),
    ] {
        let mut recorder = DiagnosticTraceRecorder::new(options);
        assert_eq!(
            recorder.observe(TraceOperation::Schema, || Ok::<_, ()>(42)),
            Ok(42)
        );
        let trace = recorder.finish();
        assert_eq!(trace.events.len(), retained);
        assert_eq!(trace.dropped_events, 2 - retained as u64);
        assert!(trace.truncated);
        assert!(trace.render_human().contains("Trace truncated"));
    }
}

#[test]
fn classified_cause_and_unknown_os_result_stay_distinct() {
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    let mut report = DiagnosticReport::new(
        DiagnosticCategory::PolicyDenied,
        "fixture_denial",
        DiagnosticStage::Authorize,
        "The owner declined the request.",
    );
    report.decision_source = Some(DiagnosticDecisionSource::Owner);
    recorder.record_failure(&report);
    report.decision_source = Some(DiagnosticDecisionSource::Os);
    recorder.record_failure(&report);
    let trace = recorder.finish();
    assert_eq!(
        trace.events[0].attribution,
        TraceAttribution::ConfirmedCause
    );
    assert_eq!(trace.events[1].attribution, TraceAttribution::Unknown);
    for event in &trace.events {
        let TraceOperation::ReportFailure { failure } = event.operation else {
            panic!("expected classified failure")
        };
        assert_eq!(failure.category, DiagnosticCategory::PolicyDenied);
        assert_eq!(failure.stage, DiagnosticStage::Authorize);
    }
    let json = trace.to_json().unwrap();
    assert!(!json.contains("fixture_denial"));
    assert!(!json.contains("The owner declined the request."));
    assert!(
        trace
            .render_human()
            .contains("category: policy denial, stage: authorize operation")
    );
}

#[test]
fn parallel_recorders_have_separate_sequences() {
    let handles: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(|| {
                let mut recorder = DiagnosticTraceRecorder::new(Default::default());
                recorder.record(TraceOperation::Schema, TraceOutcome::Completed);
                recorder.finish()
            })
        })
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    for handle in handles {
        let trace = handle.join().unwrap();
        assert!(ids.insert(trace.execution_id));
        assert_eq!(trace.events.len(), 1);
        assert_eq!(trace.events[0].sequence, 1);
    }
}

#[test]
fn sink_error_is_independent_of_command_result() {
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    let result = recorder.observe(TraceOperation::Schema, || Ok::<_, ()>(42));
    let trace = recorder.finish();
    let mut buffer = Vec::new();
    trace.write_json_line(&mut buffer).unwrap();
    assert_eq!(buffer.last(), Some(&b'\n'));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&buffer).unwrap(),
        serde_json::to_value(&trace).unwrap()
    );
    let error = trace.write_json_line(&mut BrokenSink).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(result, Ok(42));
}

#[cfg(any(unix, windows))]
#[test]
fn nonzero_workload_exit_is_an_observation_not_a_policy_failure() {
    #[cfg(unix)]
    let status = {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(7 << 8)
    };
    #[cfg(windows)]
    let status = {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(7)
    };
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    recorder.record_workload_exit(ChildCompletion::Exited(status));
    let trace = recorder.finish();
    assert_eq!(
        trace.events[0].operation,
        TraceOperation::WorkloadExit(cageforge_backend_api::TraceExit::Code { exit_code: 7 })
    );
    assert_eq!(trace.events[0].outcome, TraceOutcome::Completed);
    assert_eq!(trace.events[0].attribution, TraceAttribution::Observation);
}

#[test]
fn confirmed_stop_without_status_has_no_invented_exit_source() {
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    recorder.set_backend(cageforge_backend_api::TraceBackend::Windows);
    recorder.record_workload_exit(ChildCompletion::Terminated);
    let trace = recorder.finish();
    assert!(trace.exit_status_source.is_none());
    let event = &trace.events[0];
    assert_eq!(event.operation, TraceOperation::WorkloadTerminated);
    assert_eq!(event.outcome, TraceOutcome::Completed);
    assert_eq!(event.attribution, TraceAttribution::Observation);
    let json = serde_json::to_value(event).unwrap();
    assert_eq!(json["operation"], "workload_terminated");
    assert!(json.get("signal").is_none() && json.get("exit_code").is_none());
    assert!(trace.render_human().contains("workload terminated"));
}

#[test]
fn exit_status_origin_requires_a_reported_status() {
    use cageforge_backend_api::TraceBackend;

    for (backend, source) in [
        (TraceBackend::Linux, "linux_helper_command_status"),
        (TraceBackend::Macos, "macos_seatbelt_process_status"),
        (TraceBackend::Windows, "windows_runner_status"),
    ] {
        let mut recorder = DiagnosticTraceRecorder::new(Default::default());
        recorder.set_backend(backend);
        assert!(recorder.finish().exit_status_source.is_none());

        let mut recorder = DiagnosticTraceRecorder::new(Default::default());
        recorder.set_backend(backend);
        recorder.record_workload_exit(ChildCompletion::Exited(std::process::ExitStatus::default()));
        let trace = recorder.finish();
        assert_eq!(
            serde_json::to_value(&trace).unwrap()["exit_status_source"],
            source
        );
        let human = trace.render_human();
        assert!(human.contains("exit status source:"));
        assert_eq!(
            human.contains("launcher can exit before the service starts"),
            backend == TraceBackend::Macos
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_workload_exit_keeps_the_unsigned_status_in_both_formats() {
    use std::os::windows::process::ExitStatusExt;
    let status = std::process::ExitStatus::from_raw(0x8000_0201);
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    recorder.record_workload_exit(ChildCompletion::Exited(status));
    let trace = recorder.finish();
    assert_eq!(
        trace.events[0].operation,
        TraceOperation::WorkloadExit(cageforge_backend_api::TraceExit::Code {
            exit_code: 0x8000_0201
        })
    );
    assert_eq!(trace.events[0].attribution, TraceAttribution::Observation);
    let json: serde_json::Value = serde_json::from_str(&trace.to_json().unwrap()).unwrap();
    assert_eq!(json["events"][0]["exit_code"], 0x8000_0201u32);
    assert!(trace.render_human().contains("2147484161"));
}

#[test]
fn target_coverage_matches_the_trace_report() {
    let support = cageforge_backend_api::DiagnosticTraceSupport::current();
    let Some(backend) = support.backend else {
        return;
    };
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    recorder.set_backend(backend);
    let trace = recorder.finish();
    assert_eq!(support.collectors, trace.collectors);
    assert_eq!(support.file_open_limitation, trace.file_open_limitation);
    assert!(
        trace
            .render_human()
            .contains(support.file_open_limitation.unwrap())
    );
    let support: serde_json::Value = serde_json::from_str(&support.to_json().unwrap()).unwrap();
    let trace: serde_json::Value = serde_json::from_str(&trace.to_json().unwrap()).unwrap();
    for field in ["backend", "collectors", "file_open_limitation"] {
        assert_eq!(support[field], trace[field]);
    }
}

#[test]
fn windows_system_audit_policy_preserves_flags_and_query_errors() {
    use cageforge_backend_api::WindowsFileAuditPolicy;
    let mut trace = DiagnosticTraceRecorder::new(Default::default()).finish();
    for (policy, fields, text) in [
        (
            WindowsFileAuditPolicy::Known {
                success: true,
                failure: false,
            },
            serde_json::json!({"status":"known","success":true,"failure":false}),
            "success enabled, failure disabled",
        ),
        (
            WindowsFileAuditPolicy::Unavailable { win32_code: 5 },
            serde_json::json!({"status":"unavailable","win32_code":5}),
            "unavailable (Win32 error 5)",
        ),
    ] {
        trace.windows_file_audit_policy = Some(policy);
        assert_eq!(
            serde_json::to_value(&trace).unwrap()["windows_file_audit_policy"],
            fields
        );
        assert!(
            trace
                .render_human()
                .contains(&format!("Windows system file audit policy: {text}"))
        );

        trace.windows_handle_manipulation_audit_policy = Some(policy);
        trace.windows_file_audit_policy = Some(WindowsFileAuditPolicy::Known {
            success: false,
            failure: true,
        });
        let json = serde_json::to_value(&trace).unwrap();
        assert_eq!(json["windows_handle_manipulation_audit_policy"], fields);
        assert_eq!(json["windows_file_audit_policy"]["failure"], true);
        assert!(
            trace
                .render_human()
                .contains(&format!("Windows system Audit Handle Manipulation: {text}"))
        );
        assert!(
            trace
                .render_human()
                .contains("Windows system file audit policy: success disabled, failure enabled")
        );
        assert!(trace.events.is_empty());
    }
}

#[test]
fn system_audit_query_is_scoped_to_the_windows_target() {
    let target = cageforge_backend_api::DiagnosticTraceSupport::current();
    assert_eq!(
        target.windows_file_audit_policy.is_some(),
        cfg!(target_os = "windows")
    );
    assert_eq!(
        target.windows_handle_manipulation_audit_policy.is_some(),
        cfg!(target_os = "windows")
    );
    let trace = DiagnosticTraceRecorder::new(Default::default()).finish();
    assert!(
        !trace
            .to_json()
            .unwrap()
            .contains("windows_handle_manipulation_audit_policy")
    );
    assert!(
        !trace
            .to_json()
            .unwrap()
            .contains("windows_file_audit_policy")
    );
}

#[test]
fn windows_audit_denials_are_separate_observations_even_when_the_service_succeeds() {
    use cageforge_backend_api::{TraceBackend, WindowsFileAuditResult};

    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    recorder.set_backend(TraceBackend::Windows);
    let scan = WindowsFileAuditResult {
        denied_requests: 2,
        read_accesses: 1,
        additional_records: true,
        delivery_timed_out: false,
        win32_error: None,
    };
    recorder.record_windows_file_audit(scan);
    recorder.record_windows_file_audit(scan);
    recorder.record_workload_exit(ChildCompletion::Exited(std::process::ExitStatus::default()));
    let trace = recorder.finish();
    assert_eq!(trace.events.len(), 4);
    for event in &trace.events[..2] {
        assert_eq!(event.operation, TraceOperation::WindowsFileHandleRequest);
        assert_eq!(event.attribution, TraceAttribution::Observation);
        assert_eq!(event.outcome, TraceOutcome::Failed);
    }
    assert_eq!(
        trace.events[2].operation,
        TraceOperation::WindowsFileReadAccess
    );
    assert_eq!(trace.events[2].outcome, TraceOutcome::Completed);
    assert_eq!(trace.events[2].attribution, TraceAttribution::Observation);
    assert_eq!(
        trace.events[3].operation,
        TraceOperation::WorkloadExit(cageforge_backend_api::TraceExit::Code { exit_code: 0 })
    );
    assert!(trace.render_human().contains("Windows Security 4663: 1"));
    assert_eq!(
        serde_json::to_value(&trace).unwrap()["windows_file_audit"]["read_accesses"],
        1
    );
    assert!(trace.render_human().contains("additional records omitted"));
    assert_eq!(
        serde_json::to_value(&trace).unwrap()["windows_file_audit"]["denied_requests"],
        2
    );
}

#[test]
fn repeated_network_denials_preserve_endpoints_and_the_event_budget() {
    use cageforge_backend_api::{WindowsNetworkAuditResult, WindowsNetworkDenial};

    let mut recorder = DiagnosticTraceRecorder::new(DiagnosticTraceOptions::new(2, usize::MAX));
    for port in [443, 443, 8443] {
        recorder.record_windows_network_denial(WindowsNetworkDenial {
            destination_address: std::net::Ipv6Addr::LOCALHOST.into(),
            destination_port: port,
            protocol: 6,
            filter_id: 42,
        });
    }
    recorder.record_windows_network_audit(WindowsNetworkAuditResult::default());
    let trace = recorder.finish();
    assert_eq!(trace.dropped_events, 1);
    let json = serde_json::to_value(&trace).unwrap();
    let events = json["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event["kind"], "network");
        assert_eq!(event["operation"], "windows_outbound_connection");
        assert_eq!(event["attribution"], "observation");
        assert_eq!(event["outcome"], "failed");
        assert_eq!(event["windows_security_5157"]["destination_address"], "::1");
        assert_eq!(event["windows_security_5157"]["destination_port"], 443);
        assert_eq!(event["windows_security_5157"]["protocol"], 6);
        assert_eq!(event["windows_security_5157"]["filter_id"], 42);
    }
    assert_eq!(
        trace
            .render_human()
            .matches("TCP to [::1]:443, blocked by WFP filter 42")
            .count(),
        2
    );
}

#[test]
fn windows_audit_gap_is_a_collector_failure_without_a_workload_denial() {
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    for event_id in [4656, 4663, 5157] {
        recorder.record(
            TraceOperation::WindowsAuditUnavailable {
                event_id,
                win32_error: 15011,
            },
            TraceOutcome::Failed,
        );
    }
    let trace = recorder.finish();
    assert_eq!(trace.events.len(), 3);
    for (event, id) in trace.events.iter().zip([4656, 4663, 5157]) {
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["kind"], "lifecycle");
        assert_eq!(json["operation"], "windows_audit_unavailable");
        assert_eq!(json["attribution"], "observation");
        assert_eq!(json["event_id"], id);
        assert_eq!(json["win32_error"], 15011);
        assert!(
            trace
                .render_human()
                .contains(&format!("event {id}, Win32 error 15011"))
        );
    }
}

#[test]
fn linux_access_preserves_requested_target_and_never_becomes_a_cause() {
    use cageforge_backend_api::{LinuxAccess, LinuxFileOpen, LinuxOpenSyscall, TraceEventKind};
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    let access = LinuxAccess::File(LinuxFileOpen {
        tid: 3,
        syscall: LinuxOpenSyscall::Openat2,
        target: Some("missing\nfile".into()),
        dirfd: -100,
        flags: Some(0),
        result: -2,
    });
    recorder.record_linux_accesses(&[access], 2, true);
    let trace = recorder.finish();
    assert_eq!(trace.dropped_events, 2);
    assert!(trace.truncated);
    assert_eq!(trace.events[0].operation.kind(), TraceEventKind::Filesystem);
    assert_eq!(trace.events[0].attribution, TraceAttribution::Observation);
    assert!(trace.render_human().contains("filesystem/openat2"));
    assert!(trace.render_human().contains("missing\\nfile"));
    assert!(!trace.render_human().contains("missing\nfile"));
}

#[test]
fn windows_file_open_preserves_native_status_and_escapes_terminal_text() {
    use cageforge_backend_api::{TraceEventKind, WindowsFileOpen};
    let mut recorder = DiagnosticTraceRecorder::new(Default::default());
    let path = "\\Device\\Volume\\line\nname";
    for ntstatus in [0, 0x40000000, 0xc0000034, 0xc0000022] {
        recorder.record_windows_file_open(WindowsFileOpen {
            pid: 71,
            path: path.into(),
            ntstatus,
        });
    }
    let trace = recorder.finish();
    for (event, (status, outcome)) in trace.events.iter().zip([
        (0_u32, TraceOutcome::Completed),
        (0x40000000, TraceOutcome::Completed),
        (0xc0000034, TraceOutcome::Failed),
        (0xc0000022, TraceOutcome::Failed),
    ]) {
        assert_eq!(event.operation.kind(), TraceEventKind::Filesystem);
        assert_eq!(event.attribution, TraceAttribution::Observation);
        assert_eq!(event.outcome, outcome);
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["operation"], "windows_file_open");
        assert_eq!(
            json["windows_file_open"],
            serde_json::json!({"pid":71, "ntstatus":status, "path":path})
        );
    }
    assert_eq!(trace.events.len(), 4);
    let human = trace.render_human();
    assert!(human.contains("NTSTATUS 0xc0000022"));
    assert!(human.contains("line\\nname"));
}
