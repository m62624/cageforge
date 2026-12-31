// SPDX-License-Identifier: Apache-2.0

//! The effective view pairs each explicit source with its mandatory rules.
//! Access decisions always come from the full composition.

use std::collections::BTreeMap;
use std::io::Write;

use cageforge::{FilesystemTarget, LaunchPlan, NativePathKey};

use super::CliError;

pub(super) fn describe(out: &mut impl Write, plan: &LaunchPlan) -> Result<(), CliError> {
    let sources = plan.ceiling_sources().collect::<Vec<_>>();
    if sources.is_empty() {
        return Ok(());
    }
    let effective = plan.effective_policy()?;
    let context = effective.path_context(plan.context())?;
    let filesystem = effective.filesystem();
    let network = effective.network();
    let system = plan
        .context()
        .minimal_paths()
        .iter()
        .map(|path| NativePathKey::new(path))
        .collect::<std::collections::HashSet<_>>();
    let mut paths = BTreeMap::new();
    let mut domains = std::collections::BTreeSet::new();
    let files = filesystem.lowering();
    let connections = network.lowering();
    // The profile and any implicit approval limit precede the explicit sources.
    let start = files.layers().len() - sources.len();
    for (index, (fs, net)) in files.layers().zip(connections.layers()).enumerate() {
        let source = index.checked_sub(start).map(|i| sources[i]);
        if let Some(owner) = source {
            writeln!(out, "Ceiling       {:?}", owner.name().unwrap_or("host"))?;
            if let Some(base) = owner.base_directory() {
                writeln!(out, "  Path base   {base:?}")?;
            }
            let omitted = [
                ("filesystem", owner.filesystem()),
                ("network", owner.network()),
                ("local IPC", owner.local_ipc()),
                ("environment", owner.environment()),
            ]
            .into_iter()
            .filter_map(|(area, present)| (!present).then_some(area))
            .collect::<Vec<_>>();
            if !omitted.is_empty() {
                writeln!(out, "  No limit on {}", omitted.join(", "))?;
            }
            if owner.network() {
                writeln!(
                    out,
                    "  Network     {:?} (domains {:?}, local {:?})",
                    net.mode(),
                    net.domain_mode(),
                    net.local_network_access()
                )?;
                super::describe_rules(out, "    ", net.domains(), net.local_network_access())?;
                super::describe_limits(out, net.network_limits())?;
            }
            if owner.local_ipc() {
                writeln!(out, "  Unix sockets  {:?}", net.unix_socket_mode())?;
                for endpoint in net.local_ipc() {
                    writeln!(out, "    {:?} {:?}", endpoint.access(), endpoint.endpoint())?;
                }
            }
            if owner.environment() {
                writeln!(out, "  Environment limit applies")?;
            }
            if owner.filesystem() {
                writeln!(out, "  Filesystem  {:?}", fs.mode())?;
                for path in fs.protected_relative_paths() {
                    writeln!(out, "    Protected {path:?}")?;
                }
            }
        }
        if source.is_none() && index > 0 {
            continue;
        }
        for rule in fs.entries() {
            match rule.target() {
                FilesystemTarget::Scope(scope) => {
                    for path in context.resolve(scope) {
                        let key = NativePathKey::new(&path);
                        if source.is_some()
                            && !(rule.access() == cageforge::Access::Read && system.contains(&key))
                        {
                            writeln!(out, "    {:?} {path:?}", rule.access())?;
                        }
                        paths.insert(key, path);
                    }
                }
                FilesystemTarget::Glob(pattern) if source.is_some() => {
                    writeln!(out, "    {:?} glob {:?}", rule.access(), pattern.as_str())?;
                }
                FilesystemTarget::Glob(_) => {}
            }
            for scope in rule.read_only_subpaths() {
                for path in context.resolve(scope) {
                    if source.is_some() {
                        writeln!(out, "    Read only {path:?}")?;
                    }
                    paths.insert(NativePathKey::new(&path), path);
                }
            }
        }
        for rule in net.domains() {
            // A prefix represents a set, never a concrete destination.
            if rule.ip_prefix().is_none()
                && !rule.host().contains('*')
                && rule
                    .port_range()
                    .is_none_or(|ports| ports.start() == ports.end())
            {
                domains.insert(rule.pattern().to_owned());
            }
        }
    }

    writeln!(out, "Effective policy (all ceilings apply)")?;
    for (key, path) in paths {
        let before = plan
            .policy()
            .filesystem()
            .access_for_path(&path, plan.context())?;
        let after = filesystem.access_for_path(&path, &context)?;
        if before == after {
            if !system.contains(&key) {
                writeln!(out, "  {after:?} {path:?}")?;
            }
        } else {
            writeln!(out, "  {before:?} -> {after:?} {path:?}")?;
        }
    }
    writeln!(out, "  Network     {:?}", network.requirements().mode())?;
    for domain in domains {
        writeln!(
            out,
            "    {:?} {domain:?}",
            network.decision_for_domain(&domain)?
        )?;
    }
    super::describe_limits(out, plan.network_limits())?;
    #[cfg(target_os = "windows")]
    writeln!(out, "  Named pipes {:?}", network.windows_named_pipe_mode())?;
    let environment = effective.environment().requirements();
    writeln!(
        out,
        "  Environment {:?} (filters: {}, overrides: {})",
        environment.base(),
        environment.filters(),
        environment.overrides()
    )?;
    Ok(())
}
