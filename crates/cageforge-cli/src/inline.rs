// SPDX-License-Identifier: Apache-2.0

//! Build one profile and an optional owner limit through the config resolver.
//! Only fields explicitly supplied by the caller go into the document. Raw
//! argv stays outside it and replaces the template before planning.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use cageforge::{NativePathKey, NativePaths, PlatformId, ResolvedProfile};
use toml::{Table, Value};

use crate::{CliError, PolicyArgs};

struct Files<'a> {
    mode: Option<&'a str>,
    system: Option<&'a str>,
    system_paths: &'a [PathBuf],
    temp: Option<&'a str>,
    rules: [&'a [PathBuf]; 3],
    globs: &'a [String],
    missing: &'a [PathBuf],
    exceptions: &'a [PathBuf],
    protect: &'a [PathBuf],
    depth: Option<usize>,
    git: Option<bool>,
}

enum Layer {
    Profile(Table),
    Ceiling,
}

struct Network<'a> {
    mode: Option<&'a str>,
    domains: Option<&'a str>,
    local: Option<&'a str>,
    hosts: [&'a [String]; 2],
    socket_mode: Option<&'a str>,
    sockets: [&'a [PathBuf]; 2],
    ipc: &'a [PathBuf],
    pipes: Option<&'a str>,
    bytes: Option<u64>,
    connections: Option<u32>,
}

fn text(path: &Path) -> Result<&str, CliError> {
    path.to_str().ok_or(CliError::InvalidOptions)
}

fn put(table: &mut Table, name: &str, value: impl Into<Value>) {
    table.insert(name.to_owned(), value.into());
}

fn set(table: &mut Table, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        put(table, name, value);
    }
}

fn section(table: &mut Table, name: &str, value: Table) {
    if !value.is_empty() {
        put(table, name, value);
    }
}

fn number(table: &mut Table, name: &str, value: Option<u64>) -> Result<(), CliError> {
    if let Some(n) = value {
        put(
            table,
            name,
            i64::try_from(n).map_err(|_| CliError::InvalidOptions)?,
        );
    }
    Ok(())
}

fn paths(paths: &[PathBuf], native: &mut NativePaths) -> Value {
    Value::Array(
        paths
            .iter()
            .map(|path| Value::from(native.path(path)))
            .collect(),
    )
}

fn key(base: &Path, path: &Path) -> Result<NativePathKey, CliError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(CliError::InvalidOptions);
    }
    Ok(NativePathKey::new(&base.join(path)))
}

impl Files<'_> {
    fn table(&self, base: &Path, native: &mut NativePaths) -> Result<Table, CliError> {
        let mut fs = Table::new();
        set(&mut fs, "mode", self.mode);
        set(&mut fs, "temp", self.temp);
        if !self.system_paths.is_empty() || self.system == Some("none") {
            if self.system.is_some() && !self.system_paths.is_empty() {
                return Err(CliError::InvalidOptions);
            }
            put(&mut fs, "system", paths(self.system_paths, native));
        } else {
            set(&mut fs, "system", self.system);
        }
        if let Some(allow) = self.git {
            let mut security = Table::new();
            put(&mut security, "dangerously_allow_git_write", allow);
            section(&mut fs, "security", security);
        }
        if !self.protect.is_empty() {
            put(
                &mut fs,
                "additional_protected_paths",
                paths(self.protect, native),
            );
        }
        number(&mut fs, "glob_scan_max_depth", self.depth.map(|n| n as u64))?;

        let mut targets = HashMap::new();
        let mut rules = Vec::new();
        for (access, values) in ["read", "read-write", "deny"].into_iter().zip(self.rules) {
            for path in values {
                if targets.insert(key(base, path)?, rules.len()).is_some() {
                    return Err(CliError::InvalidOptions);
                }
                let mut rule = Table::new();
                put(&mut rule, "path", native.path(path));
                put(&mut rule, "access", access);
                rules.push(rule);
            }
        }
        for (kind, pairs) in [
            ("missing_path", self.missing),
            ("read_only_subpaths", self.exceptions),
        ] {
            if !pairs.len().is_multiple_of(2) {
                return Err(CliError::InvalidOptions);
            }
            for pair in pairs.as_chunks::<2>().0 {
                let index = targets
                    .get(&key(base, &pair[0])?)
                    .ok_or(CliError::PathModifier)?;
                let rule = &mut rules[*index];
                if kind == "missing_path" {
                    if rule.contains_key(kind) {
                        return Err(CliError::PathModifier);
                    }
                    put(rule, kind, text(&pair[1])?);
                } else {
                    if rule["access"].as_str() != Some("read-write") {
                        return Err(CliError::PathModifier);
                    }
                    rule.entry(kind)
                        .or_insert_with(|| Value::Array(Vec::new()))
                        .as_array_mut()
                        .expect("subpaths are an array")
                        .push(Value::from(native.path(&pair[1])));
                }
            }
        }
        for pattern in self.globs {
            let mut rule = Table::new();
            put(&mut rule, "glob", pattern.as_str());
            put(&mut rule, "access", "deny");
            rules.push(rule);
        }
        if !rules.is_empty() {
            put(
                &mut fs,
                "paths",
                Value::Array(rules.into_iter().map(Value::Table).collect()),
            );
        }
        Ok(fs)
    }
}

impl Network<'_> {
    fn add_to(
        &self,
        profile: &mut Table,
        layer: Layer,
        native: &mut NativePaths,
    ) -> Result<(), CliError> {
        let mut network = Table::new();
        let mut mode = self.mode;
        let mut domains = self.domains;
        if !self.hosts[0].is_empty() {
            if mode == Some("disabled") || domains.is_some_and(|d| d != "restricted") {
                return Err(CliError::NetworkConflict);
            }
            mode = Some("enabled");
            domains = Some("restricted");
        } else if !self.hosts[1].is_empty()
            && matches!(layer, Layer::Profile(_))
            && !(mode == Some("enabled") && matches!(domains, Some("enabled" | "restricted")))
        {
            return Err(CliError::NetworkConflict);
        }
        set(&mut network, "mode", mode);
        set(&mut network, "domain_mode", domains);
        set(&mut network, "local_network_access", self.local);
        set(&mut network, "unix_socket_mode", self.socket_mode);
        let mut hosts = vec![];
        let mut sockets = vec![];
        for (i, access) in ["allow", "deny"].into_iter().enumerate() {
            for name in self.hosts[i] {
                let mut rule = Table::new();
                put(&mut rule, "pattern", name.as_str());
                put(&mut rule, "access", access);
                hosts.push(Value::Table(rule));
            }
            for path in self.sockets[i] {
                let mut rule = Table::new();
                put(&mut rule, "path", native.path(path));
                put(&mut rule, "access", access);
                sockets.push(Value::Table(rule));
            }
        }
        if !hosts.is_empty() {
            put(&mut network, "domains", Value::Array(hosts));
        }
        if !sockets.is_empty() {
            put(&mut network, "unix_sockets", Value::Array(sockets));
        }
        if let Layer::Profile(gateway) = layer {
            section(&mut network, "gateway", gateway);
        }
        section(profile, "network", network);
        let mut ipc = Table::new();
        if !self.ipc.is_empty() {
            put(&mut ipc, "unix_sockets", paths(self.ipc, native));
        }
        set(&mut ipc, "windows_named_pipe_mode", self.pipes);
        section(profile, "local_ipc", ipc);
        let mut limits = Table::new();
        number(&mut limits, "bytes", self.bytes)?;
        number(&mut limits, "connections", self.connections.map(u64::from))?;
        section(profile, "network_limits", limits);
        Ok(())
    }
}

fn environment(
    inherit: Option<&str>,
    include: &[String],
    exclude: &[String],
    remove: &[String],
) -> Result<Table, CliError> {
    let mut env = Table::new();
    set(&mut env, "inherit", inherit);
    let mut filters = Table::new();
    for (action, patterns) in [("include", include), ("exclude", exclude)] {
        for key in patterns {
            if filters.insert(key.clone(), Value::from(action)).is_some() {
                return Err(CliError::InvalidOptions);
            }
        }
    }
    section(&mut env, "filters", filters);
    if !remove.is_empty() {
        put(
            &mut env,
            "remove",
            Value::Array(remove.iter().cloned().map(Value::from).collect()),
        );
    }
    Ok(env)
}

impl PolicyArgs {
    fn gateway(&self) -> Result<Table, CliError> {
        let mut gateway = Table::new();
        for (name, value) in [
            (
                "handshake_timeout_ms",
                self.gateway.gateway_handshake_timeout_ms,
            ),
            ("dns_timeout_ms", self.gateway.gateway_dns_timeout_ms),
            (
                "connect_timeout_ms",
                self.gateway.gateway_connect_timeout_ms,
            ),
            (
                "response_header_timeout_ms",
                self.gateway.gateway_response_header_timeout_ms,
            ),
            (
                "relay_idle_timeout_ms",
                self.gateway.gateway_relay_idle_timeout_ms,
            ),
            (
                "max_concurrent_connections",
                self.gateway.gateway_max_concurrent_connections,
            ),
            (
                "max_requests_per_connection",
                self.gateway.gateway_max_requests_per_connection,
            ),
            (
                "max_resolved_addresses",
                self.gateway.gateway_max_resolved_addresses,
            ),
            ("http_header_bytes", self.gateway.gateway_http_header_bytes),
        ] {
            number(&mut gateway, name, value)?;
        }
        if let Some(value) = self.gateway.gateway_relay_byte_limit.as_deref() {
            if value == "unlimited" {
                put(&mut gateway, "relay_byte_limit", value);
            } else {
                number(
                    &mut gateway,
                    "relay_byte_limit",
                    Some(value.parse().map_err(|_| CliError::InvalidOptions)?),
                )?;
            }
        }
        Ok(gateway)
    }

    fn command_table(
        &self,
        program: Option<&std::ffi::OsStr>,
        native: &mut NativePaths,
    ) -> Result<Table, CliError> {
        let mut command = Table::new();
        if let Some(cwd) = &self.command.cwd {
            put(&mut command, "working_directory", native.path(cwd));
        }
        let mut env = environment(
            self.command.env_inherit.as_deref(),
            &self.command.env_include,
            &self.command.env_exclude,
            &self.command.env_remove,
        )?;
        let mut vars = Table::new();
        for entry in &self.command.env {
            let (name, value) = entry.split_once('=').ok_or(CliError::InvalidOptions)?;
            if vars.insert(name.to_owned(), Value::from(value)).is_some() {
                return Err(CliError::InvalidOptions);
            }
        }
        section(&mut env, "set", vars);
        section(&mut command, "environment", env);
        let mut stdio = Table::new();
        set(&mut stdio, "stdin", self.command.stdin.as_deref());
        set(&mut stdio, "stdout", self.command.stdout.as_deref());
        set(&mut stdio, "stderr", self.command.stderr.as_deref());
        let mut timeout = Table::new();
        set(
            &mut timeout,
            "mode",
            self.command
                .timeout_mode
                .as_deref()
                .or(self.command.timeout_ms.map(|_| "limit")),
        );
        number(&mut timeout, "milliseconds", self.command.timeout_ms)?;
        if !stdio.is_empty() || !timeout.is_empty() {
            // Validate the command settings against the actual native program.
            // Only a preview may omit argv. Never put arguments in the document.
            let probe;
            let program = match program {
                Some(program) => program,
                None => {
                    probe = crate::inspection::probe_program()?;
                    probe.as_os_str()
                }
            };
            put(&mut command, "program", native.path(Path::new(program)));
        }
        section(&mut command, "stdio", stdio);
        section(&mut command, "timeout", timeout);
        Ok(command)
    }

    fn base_table(
        &self,
        base: &Path,
        program: Option<&std::ffi::OsStr>,
        native: &mut NativePaths,
    ) -> Result<Table, CliError> {
        let mut profile = Table::new();
        let files = Files {
            mode: self.files.filesystem_mode.as_deref(),
            system: self.files.system.as_deref(),
            system_paths: &self.files.system_path,
            temp: self.files.temp.as_deref(),
            rules: [&self.files.read, &self.files.read_write, &self.files.deny],
            globs: &self.files.deny_glob,
            missing: &self.files.missing_path,
            exceptions: &self.files.read_only_subpath,
            protect: &self.files.protect,
            depth: self.files.glob_scan_max_depth,
            git: self.files.dangerously_allow_git_write.then_some(true),
        };
        section(&mut profile, "filesystem", files.table(base, native)?);
        #[cfg(target_os = "windows")]
        let pipes = self.ipc.windows_os_pipes.then_some("os_policy");
        #[cfg(not(target_os = "windows"))]
        let pipes = None;
        let socket_mode = self.ipc.unix_socket_mode.as_deref();
        #[cfg(target_os = "windows")]
        let socket_mode = match (self.ipc.windows_os_sockets, socket_mode) {
            (true, Some(_)) => return Err(CliError::InvalidOptions),
            (true, None) => Some("enabled"),
            (false, mode) => mode,
        };
        Network {
            mode: self.network.network_mode.as_deref(),
            domains: self.network.domain_mode.as_deref(),
            local: self.network.local_network_access.as_deref(),
            hosts: [&self.network.net, &self.network.deny_net],
            socket_mode,
            sockets: [&self.ipc.allow_unix_socket, &self.ipc.deny_unix_socket],
            ipc: &self.ipc.ipc_unix_socket,
            pipes,
            bytes: self.network.network_bytes,
            connections: self.network.network_connections,
        }
        .add_to(&mut profile, Layer::Profile(self.gateway()?), native)?;
        let mut approval = Table::new();
        set(
            &mut approval,
            "mode",
            self.approval.approval_mode.as_deref(),
        );
        set(
            &mut approval,
            "persistence",
            self.approval.approval_persistence.as_deref(),
        );
        number(
            &mut approval,
            "timeout_ms",
            self.approval.approval_timeout_ms,
        )?;
        section(&mut profile, "approval", approval);
        section(
            &mut profile,
            "command",
            self.command_table(program, native)?,
        );
        #[cfg(target_os = "macos")]
        if !self.files.executable_root.is_empty() {
            let mut runtime = Table::new();
            put(
                &mut runtime,
                "executable_roots",
                paths(&self.files.executable_root, native),
            );
            section(&mut profile, "runtime", runtime);
        }
        Ok(profile)
    }

    fn ceiling_table(&self, base: &Path, native: &mut NativePaths) -> Result<Table, CliError> {
        let mut owner = Table::new();
        let files = Files {
            mode: self.owner_files.ceiling_filesystem_mode.as_deref(),
            system: self.owner_files.ceiling_system.as_deref(),
            system_paths: &self.owner_files.ceiling_system_path,
            temp: self.owner_files.ceiling_temp.as_deref(),
            rules: [
                &self.owner_files.ceiling_read,
                &self.owner_files.ceiling_read_write,
                &self.owner_files.ceiling_deny,
            ],
            globs: &self.owner_files.ceiling_deny_glob,
            missing: &self.owner_files.ceiling_missing_path,
            exceptions: &self.owner_files.ceiling_read_only_subpath,
            protect: &self.owner_files.ceiling_protect,
            depth: self.owner_files.ceiling_glob_scan_max_depth,
            git: self.owner_files.ceiling_dangerously_allow_git_write,
        };
        section(&mut owner, "filesystem", files.table(base, native)?);
        #[cfg(target_os = "windows")]
        let pipes = match self.owner_ipc.ceiling_windows_pipe_mode.as_deref() {
            Some("os-policy") => Some("os_policy"),
            Some("strict") => Some("strict"),
            None => None,
            _ => return Err(CliError::InvalidOptions),
        };
        #[cfg(not(target_os = "windows"))]
        let pipes = None;
        Network {
            mode: self.owner_network.ceiling_network_mode.as_deref(),
            domains: self.owner_network.ceiling_domain_mode.as_deref(),
            local: self.owner_network.ceiling_local_network_access.as_deref(),
            hosts: [
                &self.owner_network.ceiling_net,
                &self.owner_network.ceiling_deny_net,
            ],
            socket_mode: self.owner_ipc.ceiling_unix_socket_mode.as_deref(),
            sockets: [
                &self.owner_ipc.ceiling_allow_unix_socket,
                &self.owner_ipc.ceiling_deny_unix_socket,
            ],
            ipc: &self.owner_ipc.ceiling_ipc_unix_socket,
            pipes,
            bytes: self.owner_network.ceiling_network_bytes,
            connections: self.owner_network.ceiling_network_connections,
        }
        .add_to(&mut owner, Layer::Ceiling, native)?;
        section(
            &mut owner,
            "environment",
            environment(
                self.owner_env.ceiling_env_inherit.as_deref(),
                &self.owner_env.ceiling_env_include,
                &self.owner_env.ceiling_env_exclude,
                &self.owner_env.ceiling_env_remove,
            )?,
        );
        Ok(owner)
    }

    pub(crate) fn resolve(
        &self,
        base: &Path,
        platform: PlatformId,
        program: Option<&std::ffi::OsStr>,
    ) -> Result<ResolvedProfile, CliError> {
        if self.files.filesystem_mode.as_deref() == Some("external")
            || self.network.network_mode.as_deref() == Some("external")
        {
            return Err(CliError::InvalidOptions);
        }
        let mut document = Table::new();
        let mut native = NativePaths::default();
        let mut profile = self.base_table(base, program, &mut native)?;
        let ceiling = self.ceiling_table(base, &mut native)?;
        if !ceiling.is_empty() {
            put(&mut profile, "ceiling", "owner");
            let mut ceilings = Table::new();
            section(&mut ceilings, "owner", ceiling);
            section(&mut document, "ceilings", ceilings);
        }
        let mut profiles = Table::new();
        put(&mut profiles, "inline", profile);
        put(&mut document, "profiles", profiles);
        let source = toml::to_string(&document).map_err(|_| CliError::InvalidOptions)?;
        Ok(native.resolve(&source, "inline", platform)?)
    }
}

#[cfg(test)]
mod tests;
