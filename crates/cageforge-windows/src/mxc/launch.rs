// SPDX-License-Identifier: Apache-2.0

//! The owner probes the same request the pinned per-command runner will launch.
//! The runner cannot choose a different network mode or inherit the host environment.

use mxc_sdk::v1::{
    self,
    configs::{ProcessContainerConfig, ProcessContainerUi, ProcessContainerUiIsolation},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};

#[derive(Serialize, Deserialize)]
pub(crate) struct Launch {
    pub(crate) command: String,
    pub(crate) directory: String,
    pub(crate) environment: Vec<(String, String)>,
    pub(crate) read: Vec<String>,
    pub(crate) write: Vec<String>,
    pub(crate) deny: Vec<String>,
    pub(crate) timeout_ms: Option<u32>,
    pub(crate) inherit: bool,
    pub(crate) proxy: Option<Peer>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Peer {
    pub(crate) profile: String,
    pub(crate) port: u16,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Reply {
    Started { pid: u32, pipes: Option<[u64; 3]> },
    Exited(i32),
    TimedOut,
    Failed,
}

impl Launch {
    pub(crate) fn native(&self, direct: bool) -> v1::ContainerRequest {
        let mut native = v1::ContainerRequest::new(&self.command);
        let mut pc = ProcessContainerConfig::default();
        pc.capabilities = vec!["registryRead".into()];
        let mut ui = ProcessContainerUi::default();
        ui.isolation = ProcessContainerUiIsolation::Container;
        pc.ui = Some(ui);
        if let Some(peer) = &self.proxy {
            let mut network = v1::configs::ProcessContainerNetwork::default();
            network.allowed_proxy_peer = Some(peer.profile.clone());
            pc.network = Some(network);
        }
        native.containment = v1::Containment::ProcessContainer(pc);
        native.ui = Some(v1::UiPolicy {
            disable: false,
            ..Default::default()
        });
        native.filesystem = Some(v1::FilesystemPolicy {
            readonly_paths: self.read.clone(),
            readwrite_paths: self.write.clone(),
            denied_paths: self.deny.clone(),
            ..Default::default()
        });
        let action = if direct && self.proxy.is_none() {
            v1::NetworkAction::Allow
        } else {
            v1::NetworkAction::Deny
        };
        native.network = Some(v1::NetworkPolicy {
            egress: Some(v1::NetworkEgressPolicy {
                default: Some(action),
                ..Default::default()
            }),
            ingress: Some(v1::NetworkIngressPolicy {
                default: Some(if self.proxy.is_some() {
                    v1::NetworkAction::Allow
                } else {
                    action
                }),
                host_loopback: Some(action),
            }),
            runtime_config: self.proxy.as_ref().map(|peer| v1::NetworkRuntimeConfig {
                network_proxy: Some(format!("http://127.0.0.1:{}", peer.port)),
            }),
        });
        native.inherit_default_environment = Some(false);
        native.environment = Some(self.environment.clone());
        native.working_directory = Some(self.directory.clone());
        native.timeout_ms = self.timeout_ms;
        native
    }
}

pub(crate) fn probe(native: &v1::ContainerRequest) -> Result<bool, v1::Error> {
    let result = v1::probe(Some(native))?;
    Ok(result.error.is_none()
        && result.tier == Some("base-container")
        && result.needs_dacl_augmentation == Some(false)
        && result.probes.base_container_api_present
        && result.probes.base_container_supports_deny_paths)
}

const HEADER: [u8; 4] = *b"MXC1";
const MAX_FRAME: usize = 16 * 1024 * 1024;

pub(crate) fn send(writer: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    let data = postcard::to_stdvec(message).map_err(io::Error::other)?;
    if data.len() > MAX_FRAME {
        return Err(io::Error::other("MXC message too large"));
    }
    writer.write_all(&HEADER)?;
    writer.write_all(&(data.len() as u32).to_le_bytes())?;
    writer.write_all(&data)
}

pub(crate) fn receive<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<T> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    if header != HEADER {
        return Err(io::Error::other("MXC protocol mismatch"));
    }
    let mut len = [0; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::other("MXC message too large"));
    }
    let mut data = vec![0; len];
    reader.read_exact(&mut data)?;
    let (message, tail) = postcard::take_from_bytes(&data).map_err(io::Error::other)?;
    if !tail.is_empty() {
        return Err(io::Error::other("Unexpected MXC payload"));
    }
    Ok(message)
}
