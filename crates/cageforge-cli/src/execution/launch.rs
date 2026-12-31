// SPDX-License-Identifier: Apache-2.0

//! Resolve a command and its review before checking or launching it.

use super::permissions::permission_store_path;
use crate::cli::RunArgs;
use crate::error::CliError;
use crate::presentation::{MessageStyle, Presentation};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use cageforge::TraceBackend;
use cageforge::{DiagnosticTraceRecorder, TraceOperation};
use std::io::{self, IsTerminal, Write};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Run,
    Check,
    Explain,
}

struct Invocation {
    launch: cageforge::AuthorizedLaunch,
    helpers: Option<cageforge::NativeHelpers>,
    source: Option<cageforge::ProfileSourceContext>,
}

fn observe<T, E>(
    trace: &mut Option<&mut DiagnosticTraceRecorder>,
    operation: TraceOperation,
    action: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    match trace.as_deref_mut() {
        Some(recorder) => recorder.observe(operation, action),
        None => action(),
    }
}

pub(super) fn execute(
    mut args: RunArgs,
    action: Action,
    mut trace: Option<&mut DiagnosticTraceRecorder>,
    presentation: &mut Presentation,
) -> Result<i32, CliError> {
    use cageforge::Sandbox;
    if (action != Action::Run && (args.approve || args.permission_store.is_some()))
        || (action == Action::Explain && args.helpers.explicit())
    {
        return Err(CliError::InvalidOptions);
    }
    let platform = cageforge::PlatformId::current().map_err(cageforge::PreflightError::from)?;
    let mut overview = None;
    let (profile, base) = if let Some(path) = args.config.as_deref() {
        // Embedders can construct RunArgs without the process parser.
        if *args.policy != crate::PolicyArgs::default() {
            return Err(CliError::PolicyConflict);
        }
        let config = observe(&mut trace, TraceOperation::LoadConfiguration, || {
            cageforge::Config::from_file_reported(path)
        })?;
        if action == Action::Explain
            && args.profile.is_none()
            && config.default_profile_name().is_none()
        {
            crate::inspection::profile_overview(&config, platform, presentation)?;
            return Ok(0);
        }
        let (profile, base) = observe(&mut trace, TraceOperation::ResolveProfile, || {
            crate::inspection::select_with_base(&config, args.profile.as_deref(), platform)
        })?;
        if action == Action::Explain && args.profile.is_none() {
            overview = Some(config);
        }
        (profile, base)
    } else {
        if args.profile.is_some() {
            return Err(CliError::ProfileRequiresConfig);
        }
        let base = std::env::current_dir()?;
        let profile =
            args.policy
                .resolve(&base, platform, args.command.first().map(|s| s.as_os_str()))?;
        (profile, base)
    };
    #[cfg(target_os = "windows")]
    let profile = crate::inspection::with_backend(profile, args.windows_backend.as_deref())?;
    let runtime = observe(&mut trace, TraceOperation::ComposePolicy, || {
        Sandbox::from_profile(&profile, &base, None)
    })?;
    let source = args.config.is_some().then_some(profile);
    let mut argv = std::mem::take(&mut args.command);
    let missing = argv.is_empty() && (source.is_none() || runtime.template().is_none());
    if missing {
        if action == Action::Run {
            return Err(CliError::MissingCommand);
        }
        argv.push(crate::inspection::probe_program()?);
    }
    let mut argv = argv.into_iter();
    let launch = match argv.next() {
        Some(program) => runtime.one_shot().command(program).args(argv),
        None => runtime.one_shot().template_command()?,
    }
    .plan()?
    .terminal();
    let context = source.as_ref().map(|s| {
        s.source_context().clone().with_command(
            launch
                .command()
                .command()
                .program()
                .to_string_lossy()
                .into_owned(),
        )
    });
    let settings = launch.approval();
    let request = build_request(&launch, &args).map_err(|error| {
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        if let Some(context) = &context {
            return enrich_native_error(context.clone(), error);
        }
        error
    })?;
    if action == Action::Explain {
        if let Some(config) = overview {
            crate::inspection::profile_overview(&config, platform, presentation)?;
        }
        return crate::inspection::explain(
            &launch,
            request.as_ref(),
            &args.request_net,
            missing,
            source.as_ref(),
            presentation,
        );
    }
    let source = context;
    #[cfg(target_os = "windows")]
    crate::inspection::check_compatibility(&launch, request.as_ref()).map_err(
        |error| match &source {
            Some(source) => enrich_native_error(source.clone(), error),
            None => error,
        },
    )?;
    let helpers = args.helpers.selected()?;
    if action == Action::Check {
        return crate::inspection::check(
            &launch,
            request.as_ref(),
            &args.request_net,
            helpers.as_ref(),
            missing,
            presentation,
        )
        .map_err(|error| {
            #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
            if let Some(source) = source {
                return enrich_native_error(source, error);
            }
            error
        });
    }
    let launch = if let Some(request) = request {
        authorize_command(
            request,
            settings,
            args.approve,
            args.permission_store.as_deref(),
            |request, scope, timeout| {
                prompt_for_approval(request, &args.request_net, scope, timeout, presentation)
            },
        )?
    } else {
        launch.into_authorized()?
    };
    let invocation = Invocation {
        launch,
        source,
        helpers,
    };
    execute_native(invocation, trace, presentation)
}

fn build_request(
    launch: &cageforge::LaunchPlan,
    args: &RunArgs,
) -> Result<Option<cageforge::LaunchRequest>, CliError> {
    use cageforge::PermissionMode;
    let preflight = matches!(
        launch.approval().mode(),
        PermissionMode::Preflight | PermissionMode::PreflightAndOnDemand
    );
    let additions = !args.request_read.is_empty()
        || !args.request_read_write.is_empty()
        || !args.request_net.is_empty();
    if additions || preflight {
        let mut request = launch
            .clone()
            .request()
            .paths(&args.request_read, cageforge::Access::Read)
            .paths(&args.request_read_write, cageforge::Access::ReadWrite);
        for domain in &args.request_net {
            request = request.net(domain, cageforge::DomainAccess::Allow);
        }
        if let Some(reason) = &args.reason {
            request = request.reason(reason);
        }
        Ok(Some(request.build()?))
    } else if args.reason.is_some() {
        Err(CliError::InvalidOptions)
    } else {
        Ok(None)
    }
}

fn authorize_command(
    request: cageforge::LaunchRequest,
    settings: cageforge::ApprovalConfig,
    approve_base: bool,
    path: Option<&Path>,
    confirm: impl FnOnce(
        &cageforge::LaunchRequest,
        cageforge::PermissionScope,
        u64,
    ) -> Result<bool, CliError>,
) -> Result<cageforge::AuthorizedLaunch, CliError> {
    use cageforge::{ApprovalPersistence, GrantAuthority, PermissionScope, PermissionStore};
    let changes = !request.changes().is_empty();
    let persistent = settings.persistence() == ApprovalPersistence::Persistent;
    let store = if persistent && request.can_remember() {
        Some(PermissionStore::open(permission_store_path(path)?)?)
    } else {
        None
    };
    if let Some(store) = &store
        && let Some(grant) = store.get(&request)?
    {
        return Ok(request.authorize(grant)?);
    }
    // A CLI invocation does not own a lasting session. Store an exact
    // decision only if the host explicitly selected a store and policy.
    let scope = if store.is_some() && path.is_some() {
        PermissionScope::Persistent
    } else {
        PermissionScope::Launch
    };
    if (changes || !approve_base) && !confirm(&request, scope, settings.timeout_ms())? {
        return Err(CliError::PermissionDenied);
    }
    let grant = GrantAuthority::new().approve(&request, scope)?;
    if scope == PermissionScope::Persistent
        && let Some(store) = &store
    {
        store.put(&grant, &request)?;
    }
    Ok(request.authorize(grant)?)
}

fn prompt_for_approval(
    review: &cageforge::LaunchRequest,
    requested_network: &[String],
    scope: cageforge::PermissionScope,
    timeout_ms: u64,
    presentation: &Presentation,
) -> Result<bool, CliError> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(CliError::PermissionApprovalUnavailable);
    }
    let mut stderr = presentation.terminal_stderr().lock();
    let request = review.permissions();
    writeln!(
        stderr,
        "{} for {} {} on {}:",
        MessageStyle::Info.paint("Cageforge preflight request"),
        request.tool_id(),
        request.tool_version(),
        request.platform()
    )?;
    writeln!(stderr, "  scope: {scope:?}")?;
    writeln!(
        stderr,
        "  command: {:?} {:?}",
        review.command().command().program(),
        review.command().command().args()
    )?;
    crate::inspection::describe_request(&mut stderr, review, requested_network)?;
    for capability in request.capabilities().filesystem() {
        writeln!(
            stderr,
            "  filesystem {:?}: {:?}",
            capability.operation(),
            capability.path()
        )?;
    }
    for capability in request.capabilities().network() {
        writeln!(stderr, "  network: {:?}", capability.endpoint())?;
    }
    for capability in request.capabilities().child_processes() {
        writeln!(stderr, "  child process: {:?}", capability.program())?;
    }
    write!(
        stderr,
        "{} ",
        MessageStyle::Warning.paint("Approve this request? [y/N]")
    )?;
    stderr.flush()?;
    drop(stderr);
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    return crate::streams::approval(timeout_ms);
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = timeout_ms;
        Err(CliError::PermissionApprovalUnavailable)
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos",))]
fn execute_native(
    invocation: Invocation,
    trace: Option<&mut DiagnosticTraceRecorder>,
    presentation: &mut Presentation,
) -> Result<i32, CliError> {
    let source = invocation.source.clone();
    execute_native_inner(invocation, trace, presentation).map_err(|error| match source {
        Some(source) => enrich_native_error(source, error),
        None => error,
    })
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos",))]
fn execute_native_inner(
    invocation: Invocation,
    mut trace: Option<&mut DiagnosticTraceRecorder>,
    presentation: &mut Presentation,
) -> Result<i32, CliError> {
    if let (Some(recorder), Some(backend)) = (trace.as_deref_mut(), TraceBackend::current()) {
        recorder.set_backend(backend);
    }
    let config = crate::inspection::native_config(
        invocation.launch.gateway().clone(),
        invocation.helpers.as_ref(),
    )?;
    #[cfg(target_os = "windows")]
    let config = config.with_backend(invocation.launch.windows_backend());
    let backend = observe(&mut trace, TraceOperation::InitializeBackend, || {
        cageforge::native_sandbox_with(config)
    })?;
    let command = invocation.launch.request().command();
    let stdio = command.stdio();
    let timeout = command.timeout_policy();
    let mut child = invocation.launch.launch_observed(
        backend.as_ref(),
        trace.as_deref_mut(),
        &mut |warning| presentation.launch_warning(warning),
    )?;
    if stdio.stdout() == cageforge::StdioMode::Inherit
        && stdio.stderr() == cageforge::StdioMode::Inherit
        && let Some(recorder) = trace.as_deref_mut()
    {
        recorder.record_inherited_workload_output();
    }
    let status = observe(&mut trace, TraceOperation::Wait, || {
        crate::streams::wait(&mut child, stdio, timeout)
    })?;
    if let Some(recorder) = trace {
        child.collect_completed_trace(recorder);
        recorder.record_workload_exit(status);
    }
    Ok(status.code().unwrap_or(1))
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos",))]
fn enrich_native_error(source: cageforge::ProfileSourceContext, error: CliError) -> CliError {
    let diagnostic = cageforge::config_diagnostic_for_runtime_failure(&source, None, &error);
    CliError::NativeDiagnostic {
        diagnostic: Box::new(diagnostic),
        source: Box::new(error),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos",)))]
fn execute_native(
    _invocation: Invocation,
    _trace: Option<&mut DiagnosticTraceRecorder>,
    _presentation: &mut Presentation,
) -> Result<i32, CliError> {
    let Invocation {
        launch,
        helpers,
        source,
    } = _invocation;
    drop((launch, helpers, source));
    Err(CliError::NativeSandbox(
        cageforge::NativeSandboxError::UnsupportedPlatform {
            target_os: std::env::consts::OS,
        },
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn file_settings_survive_inheritance_platform_selection_and_argv_replacement() {
        use cageforge::{
            Config, EnvironmentOverride, PlatformId, StdioMode, StdioSpec, TimeoutPolicy,
        };
        use std::ffi::OsStr;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let path = dir.path().join("sandbox.toml");
        std::fs::write(
            &path,
            r#"
[ceilings.owner.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{ pattern = "example.org:443", access = "allow" }]
[profiles.default]
ceiling = "owner"
[profiles.default.network]
mode = "enabled"
domain_mode = "restricted"
domains = [{ pattern = "example.org:443", access = "allow" }]
gateway.dns_timeout_ms = 745
[profiles.default.command]
program = "tool"
working_directory = "work"
timeout = { mode = "limit", milliseconds = 1234 }
environment.set.KEY = "value"
[profiles.default.command.stdio]
stdout = "pipe"
[profiles.batch]
inherits = ["default"]
[profiles.batch.command.stdio]
stdin = "null"
[profiles.child]
inherits = ["batch"]
[profiles.child.platforms.linux.command.stdio]
stdin = "inherit"
[profiles.child.platforms.windows.command.stdio]
stderr = "null"
"#,
        )
        .unwrap();
        let config = Config::from_file(&path).unwrap();

        for (name, platform, stdin) in [
            ("default", PlatformId::Linux, StdioMode::Inherit),
            ("batch", PlatformId::Linux, StdioMode::Null),
            ("child", PlatformId::Macos, StdioMode::Null),
            ("child", PlatformId::Linux, StdioMode::Inherit),
            ("child", PlatformId::Windows, StdioMode::Null),
        ] {
            let (profile, base) =
                crate::inspection::select_with_base(&config, Some(name), platform).unwrap();
            let runtime = cageforge::Sandbox::from_profile(&profile, &base, None).unwrap();
            for replacement in [false, true] {
                let command = if replacement {
                    runtime.command("replacement")
                } else {
                    runtime.template_command().unwrap()
                };
                let plan = command.plan().unwrap().terminal();
                let request = plan.command();
                assert_eq!(plan.ceiling_sources().count(), 1);
                assert_eq!(plan.gateway().dns_timeout(), Duration::from_millis(745));
                assert_eq!(
                    request.command().program(),
                    OsStr::new(if replacement { "replacement" } else { "tool" })
                );
                assert_eq!(request.working_directory(), Some(work.as_path()));
                assert_eq!(
                    request.timeout_policy(),
                    TimeoutPolicy::Limit(Duration::from_millis(1234))
                );
                assert_eq!(
                    request.environment().overrides().get(OsStr::new("KEY")),
                    Some(&EnvironmentOverride::Set("value".into()))
                );
                assert_eq!(
                    request.stdio(),
                    StdioSpec::new(
                        stdin,
                        StdioMode::Pipe,
                        if platform == PlatformId::Windows {
                            StdioMode::Null
                        } else {
                            StdioMode::Inherit
                        }
                    ),
                    "{name} on {platform}"
                );
            }
        }
    }
}

#[cfg(test)]
mod approval_tests;
