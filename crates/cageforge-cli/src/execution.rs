// SPDX-License-Identifier: Apache-2.0

//! Translation from CLI values to the existing Cageforge execution API.

#[cfg(any(target_os = "windows", test))]
mod uninstall;

#[cfg(feature = "config")]
use std::io::{self, IsTerminal, Write};
#[cfg(feature = "config")]
use std::path::{Path, PathBuf};

#[cfg(feature = "config")]
use crate::cli::RunArgs;
#[cfg(target_os = "windows")]
use crate::cli::SetupCommand;
use crate::cli::{Cli, Command, PermissionsCommand};
#[cfg(feature = "config")]
use crate::cli::{PermissionsListArgs, PermissionsRevokeAllArgs, PermissionsRevokeArgs};
use crate::error::CliError;
#[cfg(any(feature = "config", target_os = "windows"))]
use crate::presentation::MessageStyle;
use crate::presentation::Presentation;
#[cfg(feature = "config")]
use cageforge::TraceBackend;
use cageforge::{DiagnosticTraceRecorder, TraceOperation, TraceOutcome};

#[cfg(all(feature = "config", any(target_os = "linux", target_os = "macos")))]
const ENV_HOME: &str = "HOME";
#[cfg(all(feature = "config", target_os = "windows"))]
const ENV_LOCAL_APP_DATA: &str = "LOCALAPPDATA";
#[cfg(all(feature = "config", target_os = "linux"))]
const ENV_XDG_STATE_HOME: &str = "XDG_STATE_HOME";
#[cfg(feature = "config")]
const CAGEFORGE_STATE_DIRECTORY: &str = "cageforge";
#[cfg(feature = "config")]
const PERMISSION_STORE_FILE: &str = "permissions.json";
#[cfg(all(feature = "config", target_os = "linux"))]
const UNIX_LOCAL_DIRECTORY: &str = ".local";
#[cfg(all(feature = "config", target_os = "linux"))]
const UNIX_STATE_DIRECTORY: &str = "state";
#[cfg(all(feature = "config", target_os = "macos"))]
const MACOS_LIBRARY_DIRECTORY: &str = "Library";
#[cfg(all(feature = "config", target_os = "macos"))]
const MACOS_APPLICATION_SUPPORT_DIRECTORY: &str = "Application Support";

#[cfg(feature = "config")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Run,
    Check,
    Explain,
}

#[cfg(feature = "config")]
struct Invocation {
    launch: cageforge::AuthorizedLaunch,
    helpers: Option<cageforge::NativeHelpers>,
    source: Option<cageforge::ProfileSourceContext>,
}

/// Executes a parsed CLI request and returns the historical eight-bit
/// embedding result. The executable preserves wider native status values.
///
/// Invocations share the host process's standard streams. Finish an interactive
/// approval before letting another invocation read stdin. For independent
/// concurrent input and output, use [cageforge::Sandbox] and per-child pipes.
pub fn execute(cli: Cli) -> Result<u8, CliError> {
    let mut presentation = Presentation::for_cli(&cli);
    execute_inner(cli, None, &mut presentation).map(|code| code as u8)
}

/// Executes a parsed request with a caller-owned lifecycle recorder and the
/// same historical eight-bit embedding result as [`execute`]. The recorder
/// is per invocation. Standard streams are shared as described in [`execute`].
pub fn execute_with_trace(
    cli: Cli,
    recorder: &mut DiagnosticTraceRecorder,
) -> Result<u8, CliError> {
    let mut presentation = Presentation::for_cli(&cli);
    execute_inner(cli, Some(recorder), &mut presentation).map(|code| code as u8)
}

pub(crate) fn execute_inner(
    cli: Cli,
    mut trace: Option<&mut DiagnosticTraceRecorder>,
    presentation: &mut Presentation,
) -> Result<i32, CliError> {
    let operation = match &cli.command {
        Command::Run(_) => Some(TraceOperation::RunCommand),
        Command::Schema => Some(TraceOperation::Schema),
        Command::Permissions(_) => Some(TraceOperation::PermissionStore),
        #[cfg(target_os = "windows")]
        Command::Setup(_) => Some(TraceOperation::Setup),
        Command::Helpers { .. }
        | Command::Manual { .. }
        | Command::Profile { .. }
        | Command::Check(_)
        | Command::Explain(_)
        | Command::Doctor(_) => None,
    };
    if let (Some(recorder), Some(operation)) = (trace.as_deref_mut(), &operation) {
        recorder.record(operation.clone(), TraceOutcome::Started);
    }
    let result = match cli.command {
        #[cfg(feature = "config")]
        Command::Run(args) => execute_run(args, Action::Run, trace.as_deref_mut(), presentation),
        #[cfg(feature = "config")]
        Command::Explain(args) => {
            execute_run(args, Action::Explain, trace.as_deref_mut(), presentation)
        }
        #[cfg(feature = "config")]
        Command::Check(args) => {
            execute_run(args, Action::Check, trace.as_deref_mut(), presentation)
        }
        #[cfg(feature = "config")]
        Command::Doctor(args) => crate::inspection::doctor(presentation, &args),
        #[cfg(feature = "config")]
        Command::Profile { command } => crate::inspection::profile(command, presentation),
        #[cfg(not(feature = "config"))]
        Command::Run(_)
        | Command::Check(_)
        | Command::Explain(_)
        | Command::Profile { .. }
        | Command::Doctor(_) => Err(CliError::ConfigFeatureRequired),
        Command::Helpers {
            command,
            directory,
            trusted_manifest,
        } => crate::helpers::execute(
            command.unwrap_or_default(),
            directory,
            trusted_manifest,
            presentation,
        ),
        Command::Schema => execute_schema(),
        Command::Manual { topic, format } => {
            crate::manual::write(std::io::stdout().lock(), format, topic)?;
            Ok(0)
        }
        Command::Permissions(command) => execute_permissions(command, presentation),
        #[cfg(target_os = "windows")]
        Command::Setup(operation) => execute_setup(operation, presentation),
    };
    if let (Some(recorder), Some(operation)) = (trace, operation) {
        recorder.record(
            operation,
            if result.is_ok() {
                TraceOutcome::Completed
            } else {
                TraceOutcome::Failed
            },
        );
    }
    result
}

#[cfg(feature = "config")]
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

#[cfg(feature = "config")]
fn execute_permissions(
    command: PermissionsCommand,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    match command {
        PermissionsCommand::List(args) => execute_permissions_list(args, presentation),
        PermissionsCommand::Revoke(args) => execute_permissions_revoke(args, presentation),
        PermissionsCommand::RevokeAll(args) => execute_permissions_revoke_all(args, presentation),
    }
}

#[cfg(not(feature = "config"))]
fn execute_permissions(
    _command: PermissionsCommand,
    _presentation: &Presentation,
) -> Result<i32, CliError> {
    Err(CliError::ConfigFeatureRequired)
}

#[cfg(feature = "config")]
fn open_permission_store(path: Option<&Path>) -> Result<cageforge::PermissionStore, CliError> {
    Ok(cageforge::PermissionStore::open(permission_store_path(
        path,
    )?)?)
}

#[cfg(feature = "config")]
fn execute_permissions_list(
    args: PermissionsListArgs,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let cursor = args
        .cursor
        .as_deref()
        .map(cageforge::GrantPageCursor::from_token)
        .transpose()?;
    let request = cageforge::GrantPageRequest::new(args.page_size, cursor)?;
    let store = open_permission_store(args.permission_store.as_deref())?;
    let page = store.list_page(request)?;
    // Keep the tab-separated stream empty when there are no rows.
    if page.entries().is_empty() && io::stdout().is_terminal() && presentation.is_human() {
        let message = if args.cursor.is_none() {
            "No saved approvals."
        } else {
            "No more approvals."
        };
        writeln!(
            presentation.terminal_stdout(),
            "{}",
            MessageStyle::Info.paint(message)
        )?;
        return Ok(0);
    }
    let mut out = io::stdout().lock();
    for entry in page.entries() {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            entry.id,
            entry.tool_id,
            entry.tool_version,
            entry.platform,
            entry.architecture,
            format!("{:?}", entry.scope).to_lowercase(),
            entry
                .expires_at
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
        )?;
    }
    if let Some(cursor) = page.next_cursor() {
        writeln!(out, "next-cursor\t{}", cursor.to_token())?;
    }
    Ok(0)
}

#[cfg(feature = "config")]
fn execute_permissions_revoke(
    args: PermissionsRevokeArgs,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let id = cageforge::GrantId::from_hex(&args.id)
        .map_err(|_| cageforge::StoreError::InvalidGrantId)?;
    let store = open_permission_store(args.permission_store.as_deref())?;
    match store.revoke(id)? {
        cageforge::RevokeResult::Revoked => {
            writeln!(
                presentation.terminal_stdout(),
                "{}\t{id}",
                MessageStyle::Success.paint("revoked")
            )?;
            Ok(0)
        }
        cageforge::RevokeResult::NotFound => Err(cageforge::StoreError::GrantNotFound.into()),
    }
}

#[cfg(feature = "config")]
fn execute_permissions_revoke_all(
    args: PermissionsRevokeAllArgs,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    if !args.yes {
        return Err(CliError::PermissionStoreConfirmationRequired);
    }
    let store = open_permission_store(args.permission_store.as_deref())?;
    store.revoke_all()?;
    writeln!(
        presentation.terminal_stdout(),
        "{}",
        MessageStyle::Success.paint("revoked-all")
    )?;
    Ok(0)
}

#[cfg(feature = "config")]
fn execute_run(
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
    let template = if args.config.is_none() {
        args.profile.as_deref()
    } else {
        None
    };
    let has_document = args.config.is_some() || template.is_some();
    // Embedders can construct RunArgs without the process parser.
    if has_document && *args.policy != crate::PolicyArgs::default() {
        return Err(CliError::PolicyConflict);
    }
    let (profile, base) = if has_document {
        let config = observe(&mut trace, TraceOperation::LoadConfiguration, || {
            crate::inspection::document(args.config.as_deref(), args.profile.as_deref())
        })?;
        if action == Action::Explain
            && args.profile.is_none()
            && config.default_profile_name().is_none()
        {
            crate::inspection::profile_overview(&config, platform, presentation)?;
            return Ok(0);
        }
        let profile = observe(&mut trace, TraceOperation::ResolveProfile, || {
            crate::inspection::select(&config, args.profile.as_deref(), platform)
        })?;
        let base = match config.base_directory() {
            Some(path) => path.to_owned(),
            None => std::env::current_dir()?,
        };
        if action == Action::Explain && args.profile.is_none() {
            overview = Some(config);
        }
        (profile, base)
    } else {
        let base = std::env::current_dir()?;
        let profile =
            args.policy
                .resolve(&base, platform, args.command.first().map(|s| s.as_os_str()))?;
        (profile, base)
    };
    #[cfg(target_os = "windows")]
    let profile = match args.windows_backend.as_deref() {
        Some(value) => profile.with_windows_backend(crate::inspection::backend_mode(value)?),
        None => profile,
    };
    let runtime = observe(&mut trace, TraceOperation::ComposePolicy, || {
        Sandbox::from_profile(&profile, &base, None)
    })?;
    let source = has_document.then_some(profile);
    let mut argv = std::mem::take(&mut args.command);
    let missing = argv.is_empty() && (!has_document || runtime.template().is_none());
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
    #[cfg(target_os = "windows")]
    if launch
        .policy()
        .filesystem()
        .entries()
        .iter()
        .any(|rule| matches!(rule.target(), cageforge::FilesystemTarget::Glob(_)))
        && cageforge::WindowsBackend::select_mode(launch.windows_backend())?
            == cageforge::WindowsBackendMode::Mxc
    {
        return Err(cageforge::WindowsBackendError::MxcGlobUnsupported.into());
    }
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
            missing,
            source.as_ref(),
            template,
            presentation,
        );
    }
    let source = context;
    #[cfg(target_os = "windows")]
    if let Err(error) = crate::streams::check_mxc(launch.command().stdio())
        && cageforge::WindowsBackend::select_mode(launch.windows_backend())?
            == cageforge::WindowsBackendMode::Mxc
    {
        return Err(match source {
            Some(source) => enrich_native_error(source, error),
            None => error,
        });
    }
    let helpers = args.helpers.selected()?;
    if action == Action::Check {
        return crate::inspection::check(
            &launch,
            request.as_ref(),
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
            |request, scope, timeout| prompt_for_approval(request, scope, timeout, presentation),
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

#[cfg(feature = "config")]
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

#[cfg(feature = "config")]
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

#[cfg(feature = "config")]
fn permission_store_path(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }

    #[cfg(target_os = "linux")]
    {
        let state_directory = match std::env::var_os(ENV_XDG_STATE_HOME) {
            Some(value) if !value.is_empty() => absolute_environment_path(value)?,
            _ => home_directory()?
                .join(UNIX_LOCAL_DIRECTORY)
                .join(UNIX_STATE_DIRECTORY),
        };
        Ok(store_path_in(state_directory))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(store_path_in(
            home_directory()?
                .join(MACOS_LIBRARY_DIRECTORY)
                .join(MACOS_APPLICATION_SUPPORT_DIRECTORY),
        ))
    }

    #[cfg(target_os = "windows")]
    {
        let local_app_data = std::env::var_os(ENV_LOCAL_APP_DATA).ok_or(
            CliError::PermissionStorePathUnavailable {
                variable: ENV_LOCAL_APP_DATA,
            },
        )?;
        Ok(store_path_in(absolute_environment_path(local_app_data)?))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(CliError::PermissionStorePathUnavailable {
            variable: "a supported platform user-data directory",
        })
    }
}

#[cfg(all(feature = "config", any(target_os = "linux", target_os = "macos")))]
fn home_directory() -> Result<PathBuf, CliError> {
    let value = std::env::var_os(ENV_HOME)
        .ok_or(CliError::PermissionStorePathUnavailable { variable: ENV_HOME })?;
    absolute_environment_path(value)
}

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn absolute_environment_path(value: std::ffi::OsString) -> Result<PathBuf, CliError> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(CliError::PermissionStorePathNotAbsolute { path })
    }
}

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn store_path_in(state_directory: PathBuf) -> PathBuf {
    state_directory
        .join(CAGEFORGE_STATE_DIRECTORY)
        .join(PERMISSION_STORE_FILE)
}

#[cfg(feature = "config")]
fn prompt_for_approval(
    review: &cageforge::LaunchRequest,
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
    crate::inspection::describe_request(&mut stderr, review)?;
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

#[cfg(target_os = "windows")]
fn setup_plan(
    target: cageforge::WindowsSetupTarget,
    automatic: bool,
    names: Option<[String; 2]>,
) -> String {
    use cageforge::WindowsSetupTarget;
    let selection = match target {
        WindowsSetupTarget::Mxc => "MXC",
        WindowsSetupTarget::Acl => "ACL",
        WindowsSetupTarget::Both => "MXC and ACL",
    };
    let mut plan = format!("Cageforge Windows setup: {selection}");
    if let Some([offline, online]) = names {
        if automatic {
            plan.push_str("\nMXC is unavailable on this host. Cageforge selected ACL.");
        }
        plan.push_str(&format!(
            "\nCageforge creates or reuses two local Windows accounts for its ACL backend.\n  {offline} (Offline and Proxy)\n  {online} (Direct)\nTo remove the installation and both accounts, run\n  {} setup uninstall",
            crate::CLI_NAME
        ));
    } else {
        plan.push_str("\nMXC Proxy uses the current Windows account.");
    }
    plan
}

#[cfg(target_os = "windows")]
fn execute_setup(
    operation: SetupCommand,
    presentation: &mut Presentation,
) -> Result<i32, CliError> {
    use std::io::Write as _;
    let mut stdout = presentation.terminal_stdout().lock();
    let state_dir = match &operation {
        SetupCommand::Status { state_dir, .. }
        | SetupCommand::Stats { state_dir, .. }
        | SetupCommand::Maintenance { state_dir, .. } => state_dir.as_deref(),
        SetupCommand::Prune { recovery: true, .. }
        | SetupCommand::Prune {
            discard_recovery: true,
            ..
        } if operation.helpers().explicit() => {
            return Err(CliError::InvalidOptions);
        }
        _ => None,
    };
    let helpers = operation.helpers().selected()?;
    let config = crate::maintenance::setup_config(state_dir, helpers.as_ref())?;
    let setup = cageforge::WindowsSetup::new(config);
    match operation {
        SetupCommand::Install {
            windows_backend, ..
        } => {
            use cageforge::{
                WindowsSetupError, WindowsSetupStaleReason, WindowsSetupStatus, WindowsSetupTarget,
                WindowsSetupVerificationError,
            };
            let target = match windows_backend.as_deref() {
                Some("mxc") => WindowsSetupTarget::Mxc,
                Some("acl") => WindowsSetupTarget::Acl,
                Some("both") => WindowsSetupTarget::Both,
                Some(_) => return Err(CliError::InvalidOptions),
                None => cageforge::WindowsSetup::automatic_target()?,
            };
            let legacy = match setup.status() {
                Ok(WindowsSetupStatus::Stale {
                    reason: WindowsSetupStaleReason::LegacyAcl,
                    ..
                }) => true,
                Err(
                    e @ (WindowsSetupError::StateDecode { .. }
                    | WindowsSetupError::Verification(
                        WindowsSetupVerificationError::CapabilityStateInvalid { .. },
                    )),
                ) => return Err(e.into()),
                // An outdated helper pair can be repaired by installation.
                _ => false,
            };
            let planned = if legacy && target.includes_mxc() {
                WindowsSetupTarget::Both
            } else {
                target
            };
            let names = planned
                .includes_acl()
                .then(cageforge::WindowsSetup::acl_account_names)
                .transpose()?;
            writeln!(
                stdout,
                "{}",
                setup_plan(
                    planned,
                    planned == WindowsSetupTarget::Acl
                        && windows_backend.is_none()
                        && !presentation.acl_warnings_disabled(),
                    names
                )
            )?;
            if legacy && presentation.is_human() {
                writeln!(
                    stdout,
                    "Upgrading the existing ACL installation. This keeps its accounts and migrates the permissions journal."
                )?;
            }
            stdout.flush()?;
            if planned.includes_acl() {
                presentation.launch_warning(&cageforge::WindowsBackend::LEGACY_ACL_WARNING);
            }
            let details = setup.install_for(target)?;
            writeln!(
                stdout,
                "{} (state directory: {:?})",
                MessageStyle::Success.paint("Windows Cageforge setup is ready"),
                details.state_directory()
            )?;
        }
        SetupCommand::Stats { .. } => crate::maintenance::stats(&mut stdout, &setup)?,
        SetupCommand::Maintenance { edits, .. } => {
            crate::maintenance::configure(&mut stdout, &setup, edits)?
        }
        SetupCommand::Prune {
            project,
            all,
            recovery,
            discard_recovery,
            dry_run,
            ..
        } => match (project.as_deref(), all, recovery, discard_recovery) {
            (None, false, true, false) | (None, false, false, true) => {
                let report = setup.prune_recovery(discard_recovery, dry_run)?;
                let text = uninstall::recovery_report(
                    report.restored,
                    report.unresolved,
                    discard_recovery,
                    dry_run,
                    presentation.is_human(),
                );
                writeln!(stdout, "{text}")?;
            }
            (Some(_), false, false, false) | (None, true, false, false) => {
                let report = setup.prune(project.as_deref(), dry_run)?;
                let outcome = if dry_run { "Planned" } else { "Completed" };
                writeln!(
                    stdout,
                    "{outcome}  restored {}  shared {}",
                    report.restored, report.shared
                )?;
            }
            // Callers can construct a command without going through clap.
            _ => return Err(CliError::InvalidOptions),
        },
        SetupCommand::Status { state_dir, .. } => match setup.status()? {
            cageforge::WindowsSetupStatus::Missing { marker_path } => {
                writeln!(
                    stdout,
                    "{} ({marker_path:?})",
                    MessageStyle::Warning.paint("Windows Cageforge setup is missing")
                )?;
                if presentation.is_human() && state_dir.is_none() && helpers.is_none() {
                    writeln!(stdout, "{}", crate::helper_advice::setup_hint())?;
                }
            }
            cageforge::WindowsSetupStatus::Stale {
                marker_path,
                reason,
            } => {
                writeln!(
                    stdout,
                    "{} ({marker_path:?}, reason: {reason:?})",
                    MessageStyle::Warning.paint("Windows Cageforge setup is stale")
                )?;
                if presentation.is_human() && state_dir.is_none() && helpers.is_none() {
                    let hint = if reason == cageforge::WindowsSetupStaleReason::LegacyAcl {
                        crate::helper_advice::legacy_setup_hint(matches!(
                            cageforge::WindowsSetup::automatic_target(),
                            Ok(cageforge::WindowsSetupTarget::Mxc)
                        ))
                    } else {
                        crate::helper_advice::setup_hint()
                    };
                    writeln!(stdout, "{hint}")?;
                }
            }
            cageforge::WindowsSetupStatus::Ready(details) => {
                writeln!(
                    stdout,
                    "{} (version {}, state directory: {:?})",
                    MessageStyle::Success.paint("Windows Cageforge setup is ready"),
                    details.version(),
                    details.state_directory()
                )?;
                crate::maintenance::installed(&mut stdout, &setup, details.backends())?;
            }
        },
        SetupCommand::Uninstall { .. } => {
            use std::io::IsTerminal as _;
            let stderr = std::io::stderr();
            let mut progress = uninstall::Progress::new(
                presentation.is_human(),
                std::io::stdout().is_terminal(),
                stderr.is_terminal(),
                stderr,
            );
            let result = setup.uninstall_with_progress(|event| {
                if let Some(progress) = &mut progress {
                    progress.update(event.completed, event.total, std::time::Instant::now());
                }
            });
            if let Some(progress) = progress {
                progress.finish();
            }
            let report = result?;
            uninstall::report(
                &mut stdout,
                report.restored,
                report.unresolved,
                presentation.is_human(),
            )?;
        }
    }
    Ok(0)
}

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "windows", target_os = "macos",)
))]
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

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "windows", target_os = "macos",)
))]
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

#[cfg(all(
    feature = "config",
    any(target_os = "linux", target_os = "windows", target_os = "macos",)
))]
fn enrich_native_error(source: cageforge::ProfileSourceContext, error: CliError) -> CliError {
    let diagnostic = cageforge::config_diagnostic_for_runtime_failure(&source, None, &error);
    CliError::NativeDiagnostic {
        diagnostic: Box::new(diagnostic),
        source: Box::new(error),
    }
}

#[cfg(all(
    feature = "config",
    not(any(target_os = "linux", target_os = "windows", target_os = "macos",))
))]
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

#[cfg(feature = "config")]
fn execute_schema() -> Result<i32, CliError> {
    println!("{}", cageforge::config_schema_json()?);
    Ok(0)
}

#[cfg(not(feature = "config"))]
fn execute_schema() -> Result<i32, CliError> {
    Err(CliError::ConfigFeatureRequired)
}

#[cfg(all(test, feature = "config"))]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn install_notices_identify_the_accounts_before_elevation() {
        use cageforge::WindowsSetupTarget::{Acl, Both, Mxc};
        let names = || Some(["CgfOff_0123456789ab".into(), "CgfOn_0123456789ab".into()]);
        insta::assert_snapshot!("install_acl_auto", setup_plan(Acl, true, names()));
        insta::assert_snapshot!("install_acl", setup_plan(Acl, false, names()));
        insta::assert_snapshot!("install_both", setup_plan(Both, false, names()));
        insta::assert_snapshot!("install_mxc", setup_plan(Mxc, true, None));
    }

    #[test]
    fn explicit_streams_survive_profile_and_argv_selection() {
        use cageforge::{Config, PlatformId, StdioMode, StdioSpec};

        let config = Config::from_toml(
            r#"
[profiles.default.command]
program = "tool"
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

        for (name, platform, stdin) in [
            ("default", PlatformId::Linux, StdioMode::Inherit),
            ("batch", PlatformId::Linux, StdioMode::Null),
            ("child", PlatformId::Macos, StdioMode::Null),
            ("child", PlatformId::Linux, StdioMode::Inherit),
            ("child", PlatformId::Windows, StdioMode::Null),
        ] {
            let profile = config.resolve_for_platform(name, platform).unwrap();
            for replacement in [false, true] {
                let cwd = std::env::current_dir().unwrap();
                let runtime = cageforge::Sandbox::from_profile(&profile, &cwd, None).unwrap();
                let command = if replacement {
                    runtime.command("replacement")
                } else {
                    runtime.template_command().unwrap()
                };
                let plan = command.plan().unwrap().terminal();
                let request = plan.command();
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

    #[test]
    fn explicit_store_path_has_priority() {
        let explicit = Path::new("/tmp/cageforge-test/permissions.json");
        assert_eq!(permission_store_path(Some(explicit)).unwrap(), explicit);
    }

    #[test]
    fn default_store_path_uses_the_native_cageforge_suffix() {
        let path = permission_store_path(None).unwrap();
        assert!(path.ends_with(Path::new("cageforge/permissions.json")));
    }

    #[test]
    fn environment_store_roots_must_be_absolute() {
        let error = absolute_environment_path(std::ffi::OsString::from("relative/state"))
            .expect_err("relative environment path must be rejected");
        assert!(matches!(
            error,
            CliError::PermissionStorePathNotAbsolute { .. }
        ));
    }
}

#[cfg(all(test, feature = "config"))]
mod approval_tests;
