// SPDX-License-Identifier: Apache-2.0

//! Bind the SDK client to the installed AppContainer receiver. Only Proxy
//! requires this setup. A policy check never starts the receiver or gateway.

use super::{Error, Request};
use crate::WindowsBackend;
use crate::account_identity::proxy_peer_profile;
use crate::capability::store::{CapabilityActiveLease, CapabilityStateStore};
use crate::error::WindowsSetupError;
use crate::network::{WindowsProxyIngress, WindowsProxyRoute};
use crate::setup::verification::{PinnedRunnerResources, Verification};
use crate::setup::{WindowsSetup, WindowsSetupDetails};
use std::net::{Ipv4Addr, SocketAddrV4};

pub(super) struct Peer {
    setup: WindowsSetupDetails,
    address: SocketAddrV4,
}

pub(super) struct Active {
    pub(super) route: WindowsProxyRoute,
    _resources: PinnedRunnerResources,
    _lease: CapabilityActiveLease,
}

impl Peer {
    pub(super) fn inspect(backend: &WindowsBackend) -> Result<Self, Error> {
        let setup = WindowsSetup::new(backend.config().setup().clone())
            .verify_inner(Verification::ReadOnly)?;
        if !setup.backends().includes_mxc() {
            return Err(WindowsSetupError::BackendMissing { backend: "mxc" }.into());
        }
        let port = crate::peer_firewall::mxc_port(setup.proxy_ports()).ok_or(Error::MxcPolicy(
            "The proxy requires a verified receiver port.",
        ))?;
        Ok(Self {
            setup,
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        })
    }

    pub(super) fn address(&self) -> SocketAddrV4 {
        self.address
    }

    pub(super) fn profile(&self) -> String {
        proxy_peer_profile(self.setup.owner_sid(), self.address.port())
    }

    pub(super) fn start(
        self,
        backend: &WindowsBackend,
        request: &Request<'_>,
    ) -> Result<Active, Error> {
        let lease = CapabilityStateStore::new(self.setup.state_directory(), self.setup.owner_sid())
            .acquire_active_lease()
            .map_err(Error::filesystem_enforcement)?;
        let resources =
            PinnedRunnerResources::open(&self.setup).map_err(WindowsSetupError::from)?;
        resources
            .verify_launch_security(self.setup.owner_sid(), self.setup.runner_reader())
            .map_err(WindowsSetupError::from)?;
        let ingress = WindowsProxyIngress::for_mxc(&self.setup, &resources, self.address.port())?;
        if ingress.address() != self.address {
            return Err(Error::MxcPolicy("The installed proxy endpoint changed."));
        }
        let route = ingress.register_route(
            request.sandbox(backend)?.network().clone(),
            backend.config().network_gateway_config().clone(),
        )?;
        Ok(Active {
            route,
            _resources: resources,
            _lease: lease,
        })
    }
}
