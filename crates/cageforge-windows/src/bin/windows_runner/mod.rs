// SPDX-License-Identifier: Apache-2.0

mod bootstrap;
mod desktop;
mod identity;
mod mxc;
mod object_security;
mod package;
mod peer;
mod peer_policy;
mod process;
mod security_environment;
mod token;

use std::error::Error;
use std::ffi::{OsString, c_void};
use std::fs::File;
use std::process::ExitCode;

use crate::runner_installation::COMMAND_RUNNER_NAME;
use crate::runner_protocol::{
    RunnerBootstrapStage, RunnerMessage, WindowsRunnerFailure, WindowsRunnerFailureCode,
    WindowsRunnerFailureStage, WindowsRunnerProtocolError, read_frame, write_frame,
};

struct RunnerArguments {
    request_pipe: String,
    response_pipe: String,
}

struct AuthenticatedTransport {
    request: File,
    response: File,
    account: identity::AuthenticatedRunnerAccount,
}

impl RunnerArguments {
    fn parse(
        request_pipe: OsString,
        mut arguments: impl Iterator<Item = OsString>,
    ) -> Result<Self, identity::RunnerAuthenticationError> {
        let response_pipe = arguments
            .next()
            .ok_or(identity::RunnerAuthenticationError::MissingPipeArguments)?;
        if arguments.next().is_some() {
            return Err(identity::RunnerAuthenticationError::UnexpectedArgument);
        }
        let request_pipe = request_pipe
            .into_string()
            .map_err(|_| identity::RunnerAuthenticationError::NonUnicodePipeName)?;
        let response_pipe = response_pipe
            .into_string()
            .map_err(|_| identity::RunnerAuthenticationError::NonUnicodePipeName)?;
        Ok(Self {
            request_pipe,
            response_pipe,
        })
    }
}

impl AuthenticatedTransport {
    fn open_pipes(
        arguments: &RunnerArguments,
    ) -> Result<(File, File), identity::RunnerAuthenticationError> {
        let request = identity::open_pipe(&arguments.request_pipe, identity::PipeDirection::Read)?;
        let response =
            identity::open_pipe(&arguments.response_pipe, identity::PipeDirection::Write)?;
        Ok((request, response))
    }

    fn authenticate(
        installed: &identity::InstalledRunnerIdentity,
        request: &File,
        response: &File,
        parent_process_handle: u64,
        parent_token_handle: u64,
    ) -> Result<identity::AuthenticatedRunnerAccount, identity::RunnerAuthenticationError> {
        identity::authenticate_transport(
            installed,
            request,
            response,
            parent_process_handle,
            parent_token_handle,
        )
    }

    fn fail(&mut self, failure: WindowsRunnerFailure) -> ExitCode {
        let stage = failure.stage();
        let code = failure.code();
        let native_code = failure.native_code();
        let detail = failure.detail().to_string();
        if let Err(error) = write_frame(&mut self.response, RunnerMessage::Failed { failure }) {
            eprintln!(
                "{COMMAND_RUNNER_NAME}: failed to report {stage:?}/{code:?} ({native_code:?}): {detail}: {error}"
            );
        }
        ExitCode::from(125)
    }
}

fn range_fits_buffer(buffer: &[u8], pointer: *const u8, length: usize) -> bool {
    let start = buffer.as_ptr() as usize;
    let Some(end) = start.checked_add(buffer.len()) else {
        return false;
    };
    let pointer = pointer as usize;
    let Some(pointer_end) = pointer.checked_add(length) else {
        return false;
    };
    pointer >= start && pointer_end <= end
}

fn sid_fits_buffer(buffer: &[u8], sid: *const c_void) -> bool {
    let Some(offset) = (sid as usize).checked_sub(buffer.as_ptr() as usize) else {
        return false;
    };
    if !range_fits_buffer(buffer, sid.cast(), crate::acl_contract::SID_HEADER_BYTES) {
        return false;
    }
    let Some(length) = crate::acl_contract::sid_length_from_count(buffer[offset + 1]) else {
        return false;
    };
    range_fits_buffer(buffer, sid.cast(), length)
}

pub(super) fn run() -> ExitCode {
    let mut raw_arguments = std::env::args_os();
    let _program = raw_arguments.next();
    let Some(first) = raw_arguments.next() else {
        let error = identity::RunnerAuthenticationError::MissingPipeArguments;
        eprintln!("{COMMAND_RUNNER_NAME}: {error}");
        return ExitCode::from(RunnerBootstrapStage::Arguments as u8);
    };
    if first == "--cageforge-mxc-broker-v1" {
        return mxc::run(raw_arguments);
    }
    if first == "--cageforge-proxy-peer" {
        return peer::run_receiver(raw_arguments);
    }
    if first == crate::runner_protocol::BOOTSTRAP_MODE {
        return bootstrap::run(raw_arguments);
    }
    let arguments = match RunnerArguments::parse(first, raw_arguments) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("{COMMAND_RUNNER_NAME}: {error}");
            return ExitCode::from(RunnerBootstrapStage::Arguments as u8);
        }
    };
    let (mut request, mut response) = match AuthenticatedTransport::open_pipes(&arguments) {
        Ok(pipes) => pipes,
        Err(error) => {
            eprintln!("{COMMAND_RUNNER_NAME}: {error}");
            std::process::exit(bootstrap_exit_code(&error) as i32);
        }
    };
    let installed = match identity::InstalledRunnerIdentity::verify() {
        Ok(installed) => installed,
        Err(error) => return report_bootstrap_failure(&mut response, &error),
    };
    let parent_process_handle = match read_frame(&mut request) {
        Ok(RunnerMessage::ParentIdentity {
            process_handle,
            token_handle,
        }) => (process_handle, token_handle),
        Ok(message) => {
            return report_bootstrap_failure(
                &mut response,
                &identity::RunnerAuthenticationError::ParentIdentityMessage {
                    actual: message.kind(),
                },
            );
        }
        Err(source) => {
            return report_bootstrap_failure(
                &mut response,
                &identity::RunnerAuthenticationError::ParentIdentityFrame { source },
            );
        }
    };
    let account = match AuthenticatedTransport::authenticate(
        &installed,
        &request,
        &response,
        parent_process_handle.0,
        parent_process_handle.1,
    ) {
        Ok(account) => account,
        Err(error) => return report_bootstrap_failure(&mut response, &error),
    };
    let mut transport = AuthenticatedTransport {
        request,
        response,
        account,
    };
    let mut lease: Option<(String, package::Profile)> = None;
    loop {
        if let Err(error) = write_frame(&mut transport.response, RunnerMessage::Ready) {
            eprintln!("{COMMAND_RUNNER_NAME}: failed to report authenticated readiness: {error}");
            return ExitCode::from(125);
        }
        let message = match read_frame(&mut transport.request) {
            Ok(message) => message,
            Err(error) => {
                let failure = runner_failure(
                    WindowsRunnerFailureStage::Request,
                    WindowsRunnerFailureCode::RequestFrame,
                    error
                        .source()
                        .and_then(|source| source.downcast_ref::<std::io::Error>())
                        .and_then(std::io::Error::raw_os_error)
                        .and_then(|code| u32::try_from(code).ok()),
                    error.to_string(),
                );
                return transport.fail(failure);
            }
        };
        if let Some((_, profile)) = &mut lease {
            if matches!(message, RunnerMessage::EndSession) {
                if let Err(error) = profile.release() {
                    return transport.fail(runner_failure(
                        error.stage(),
                        error.failure_code(),
                        error.native_code(),
                        error.to_string(),
                    ));
                }
                return match write_frame(&mut transport.response, RunnerMessage::SessionClosed) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(_) => ExitCode::from(125),
                };
            }
            if !matches!(message, RunnerMessage::SessionSpawn { .. }) {
                return transport.fail(runner_failure(
                    WindowsRunnerFailureStage::Request,
                    WindowsRunnerFailureCode::RequestFrame,
                    None,
                    "unexpected idle session request",
                ));
            }
        }
        if let RunnerMessage::StartProxyPeer {
            port,
            job,
            commands,
            events,
        } = message
        {
            if !transport
                .account
                .matches(crate::runner_protocol::RunnerAccount::Offline)
            {
                return transport.fail(runner_failure(
                    WindowsRunnerFailureStage::Request,
                    WindowsRunnerFailureCode::RequestedAccountMismatch,
                    None,
                    "proxy receiver requires offline account",
                ));
            }
            return match peer::supervise(&mut transport, port, job, commands, events) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => transport.fail(runner_failure(
                    WindowsRunnerFailureStage::Process,
                    WindowsRunnerFailureCode::ProxyPeer,
                    error.raw_os_error().map(|e| e as u32),
                    error.to_string(),
                )),
            };
        }
        let persistent = matches!(message, RunnerMessage::SessionSpawn { .. });
        let (RunnerMessage::Spawn { request } | RunnerMessage::SessionSpawn { request }) = message
        else {
            let protocol_error = WindowsRunnerProtocolError::UnexpectedMessage {
                phase: "initial spawn request",
                actual: message.kind(),
            };
            let failure = runner_failure(
                WindowsRunnerFailureStage::Request,
                WindowsRunnerFailureCode::RequestFrame,
                None,
                protocol_error.to_string(),
            );
            return transport.fail(failure);
        };
        if !transport.account.matches(request.account)
            || persistent
                && (request.account != crate::runner_protocol::RunnerAccount::Offline
                    || request.proxy.is_some()
                    || lease
                        .as_ref()
                        .is_some_and(|(tag, _)| tag != &request.package_tag))
        {
            let failure = runner_failure(
                WindowsRunnerFailureStage::Request,
                WindowsRunnerFailureCode::RequestedAccountMismatch,
                None,
                "spawn request selected a different provisioned account",
            );
            return transport.fail(failure);
        }
        let token = match token::RestrictedPrimaryToken::create(&request, transport.account.sid()) {
            Ok(token) => token,
            Err(error) => {
                let failure = runner_failure(
                    error.stage(),
                    error.failure_code(),
                    error.native_code(),
                    error.to_string(),
                );
                return transport.fail(failure);
            }
        };
        // Keep a separate registration lease. Each child still acquires and
        // verifies its own package, token, desktop, Job and standard handles.
        if persistent && lease.is_none() {
            let profile = match package::Profile::acquire(&request.package_tag, token.user_sid()) {
                Ok(profile) => profile,
                Err(error) => {
                    return transport.fail(runner_failure(
                        error.stage(),
                        error.failure_code(),
                        error.native_code(),
                        error.to_string(),
                    ));
                }
            };
            lease = Some((request.package_tag.clone(), profile));
        }
        let (mut process, thread) = match process::SpawnedProcess::start_suspended(
            &token,
            request,
            installed.owner_sid(),
        ) {
            Ok(process) => process,
            Err(error) => {
                let failure = runner_failure(
                    error.stage(),
                    error.failure_code(),
                    error.native_code(),
                    error.to_string(),
                );
                return transport.fail(failure);
            }
        };
        let process_id = process.id();
        if let Err(error) = write_frame(
            &mut transport.response,
            RunnerMessage::Suspended { process_id },
        ) {
            return transport.fail(runner_failure(
                WindowsRunnerFailureStage::Process,
                WindowsRunnerFailureCode::ResponseFrame,
                None,
                error.to_string(),
            ));
        }
        if let Err(failure) = require_resume_confirmation(&mut transport.request, process_id) {
            drop(process);
            return transport.fail(failure);
        }
        if let Err(error) = process::SpawnedProcess::resume_verified(thread) {
            drop(process);
            return transport.fail(runner_failure(
                error.stage(),
                error.failure_code(),
                error.native_code(),
                error.to_string(),
            ));
        }
        if let Err(error) = write_frame(
            &mut transport.response,
            RunnerMessage::Spawned {
                process_id: process.id(),
            },
        ) {
            let failure = runner_failure(
                WindowsRunnerFailureStage::Process,
                WindowsRunnerFailureCode::ResponseFrame,
                None,
                error.to_string(),
            );
            return transport.fail(failure);
        }
        let exit_code = match process.wait() {
            Ok(exit_code) => exit_code,
            Err(error) => {
                let failure = runner_failure(
                    error.stage(),
                    error.failure_code(),
                    error.native_code(),
                    error.to_string(),
                );
                return transport.fail(failure);
            }
        };
        drop(process);
        drop(token);
        match write_frame(&mut transport.response, RunnerMessage::Exited { exit_code }) {
            Ok(()) if persistent => continue,
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{COMMAND_RUNNER_NAME}: failed to report process exit: {error}");
                return ExitCode::from(125);
            }
        }
    }
}

fn require_resume_confirmation(
    reader: &mut impl std::io::Read,
    process_id: u32,
) -> Result<(), WindowsRunnerFailure> {
    let detail = match read_frame(reader) {
        Ok(RunnerMessage::ResumeVerified {
            process_id: verified,
        }) if verified == process_id => return Ok(()),
        Ok(RunnerMessage::ResumeVerified { .. }) => {
            "parent confirmed a different suspended process".into()
        }
        Ok(message) => format!("expected Job confirmation, received {}", message.kind()),
        Err(error) => error.to_string(),
    };
    Err(runner_failure(
        WindowsRunnerFailureStage::Request,
        WindowsRunnerFailureCode::RequestFrame,
        None,
        detail,
    ))
}

fn runner_failure(
    stage: WindowsRunnerFailureStage,
    code: WindowsRunnerFailureCode,
    native_code: Option<u32>,
    detail: impl Into<String>,
) -> WindowsRunnerFailure {
    WindowsRunnerFailure {
        stage,
        code,
        native_code,
        detail: detail.into(),
    }
}

fn bootstrap_exit_code(error: &identity::RunnerAuthenticationError) -> u32 {
    const BOOTSTRAP_STATUS_PREFIX: u32 = 0xcf00_0000;

    match error.native_code() {
        Some(native_code) if native_code <= u16::MAX as u32 => {
            BOOTSTRAP_STATUS_PREFIX | ((error.bootstrap_stage() as u32) << 16) | native_code
        }
        Some(_) | None => error.bootstrap_stage() as u32,
    }
}

fn report_bootstrap_failure(
    response: &mut File,
    error: &identity::RunnerAuthenticationError,
) -> ExitCode {
    let failure = authentication_failure(error);
    if let Err(write_error) = write_frame(response, RunnerMessage::Failed { failure }) {
        eprintln!(
            "{COMMAND_RUNNER_NAME}: failed to report bootstrap failure {error}: {write_error}"
        );
        return ExitCode::from(error.bootstrap_stage() as u8);
    }
    ExitCode::from(125)
}

fn authentication_failure(error: &identity::RunnerAuthenticationError) -> WindowsRunnerFailure {
    let code = match error {
        identity::RunnerAuthenticationError::CurrentExecutable { .. }
        | identity::RunnerAuthenticationError::MissingInstallDirectory => {
            WindowsRunnerFailureCode::ManifestPath
        }
        identity::RunnerAuthenticationError::ManifestLocationMismatch => {
            WindowsRunnerFailureCode::InstalledResourceSecurity
        }
        identity::RunnerAuthenticationError::ManifestRead { .. }
        | identity::RunnerAuthenticationError::ExecutableRead { .. } => {
            WindowsRunnerFailureCode::InstalledResourceRead
        }
        identity::RunnerAuthenticationError::ManifestDecode { .. }
        | identity::RunnerAuthenticationError::ManifestVersion
        | identity::RunnerAuthenticationError::ManifestAccountBinding => {
            WindowsRunnerFailureCode::ManifestDecode
        }
        identity::RunnerAuthenticationError::InstalledResourceSecurity { .. } => {
            WindowsRunnerFailureCode::InstalledResourceSecurity
        }
        identity::RunnerAuthenticationError::RunnerDigestMismatch => {
            WindowsRunnerFailureCode::RunnerDigestMismatch
        }
        identity::RunnerAuthenticationError::PipeOpen { .. } => WindowsRunnerFailureCode::PipeOpen,
        identity::RunnerAuthenticationError::PipeServerPidRead { .. }
        | identity::RunnerAuthenticationError::PipeServerMismatch
        | identity::RunnerAuthenticationError::InvalidPipeServerPid => {
            WindowsRunnerFailureCode::PipeServerMismatch
        }
        identity::RunnerAuthenticationError::ParentIdentityFrame { .. }
        | identity::RunnerAuthenticationError::ParentIdentityMessage { .. } => {
            WindowsRunnerFailureCode::ParentIdentityFrame
        }
        identity::RunnerAuthenticationError::ParentIdentityHandle { .. }
        | identity::RunnerAuthenticationError::ParentIdentityPidMismatch { .. } => {
            WindowsRunnerFailureCode::ParentIdentityHandle
        }
        identity::RunnerAuthenticationError::ParentIdentityToken { .. } => {
            WindowsRunnerFailureCode::ParentIdentityToken
        }
        identity::RunnerAuthenticationError::RunnerTokenOpen { .. }
        | identity::RunnerAuthenticationError::TokenUserRead { .. }
        | identity::RunnerAuthenticationError::InvalidTokenUser
        | identity::RunnerAuthenticationError::TokenUserFormat { .. } => {
            WindowsRunnerFailureCode::RunnerTokenOpen
        }
        identity::RunnerAuthenticationError::RunnerAccountMismatch => {
            WindowsRunnerFailureCode::RunnerAccountMismatch
        }
        identity::RunnerAuthenticationError::ServerOwnerMismatch => {
            WindowsRunnerFailureCode::ServerOwnerMismatch
        }
        identity::RunnerAuthenticationError::MissingPipeArguments
        | identity::RunnerAuthenticationError::UnexpectedArgument
        | identity::RunnerAuthenticationError::NonUnicodePipeName
        | identity::RunnerAuthenticationError::InvalidPipeName => {
            WindowsRunnerFailureCode::RequestFrame
        }
    };
    runner_failure(
        WindowsRunnerFailureStage::Authentication,
        code,
        error.native_code(),
        error.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::{RunnerMessage, require_resume_confirmation, write_frame};

    #[test]
    fn suspended_child_requires_complete_confirmation_for_its_pid() {
        let encode = |message| {
            let mut bytes = Vec::new();
            write_frame(&mut bytes, message).unwrap();
            bytes
        };
        let valid = encode(RunnerMessage::ResumeVerified { process_id: 42 });
        assert!(require_resume_confirmation(&mut valid.as_slice(), 42).is_ok());
        let mut truncated = valid.clone();
        truncated.pop();
        for invalid in [
            Vec::new(),
            truncated,
            encode(RunnerMessage::Spawned { process_id: 42 }),
            encode(RunnerMessage::ResumeVerified { process_id: 43 }),
        ] {
            assert!(require_resume_confirmation(&mut invalid.as_slice(), 42).is_err());
        }
    }
}
