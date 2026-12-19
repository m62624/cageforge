// SPDX-License-Identifier: Apache-2.0

//! Strict host and port parsing shared by HTTP and SOCKS5.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use hyper::http::uri::Authority as HttpAuthority;

use crate::GatewayError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Authority {
    host: String,
    port: u16,
}

impl Authority {
    pub(crate) fn parse(value: &str, default_port: Option<u16>) -> Result<Self, GatewayError> {
        if value.contains('@') {
            return Err(GatewayError::InvalidAuthority {
                authority: value.to_string(),
            });
        }
        let parsed =
            HttpAuthority::from_str(value).map_err(|_| GatewayError::InvalidAuthority {
                authority: value.to_string(),
            })?;
        let port = parsed
            .port_u16()
            .or(default_port)
            .filter(|port| *port != 0)
            .ok_or_else(|| GatewayError::InvalidAuthority {
                authority: value.to_string(),
            })?;
        let parsed_host = parsed.host();
        let host = parsed_host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(parsed_host);
        if host.is_empty() {
            return Err(GatewayError::InvalidAuthority {
                authority: value.to_string(),
            });
        }
        Ok(Self {
            host: host.to_string(),
            port,
        })
    }

    pub(crate) fn from_host_port(host: String, port: u16) -> Result<Self, GatewayError> {
        if host.is_empty() || port == 0 {
            return Err(GatewayError::InvalidAuthority {
                authority: format!("{host}:{port}"),
            });
        }
        let display = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Self::parse(&display, None)
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn literal_address(&self) -> Option<SocketAddr> {
        self.host
            .parse::<IpAddr>()
            .ok()
            .map(|address| SocketAddr::new(address, self.port))
    }

    pub(crate) fn same_endpoint(&self, other: &Self) -> bool {
        canonical_host(&self.host) == canonical_host(&other.host) && self.port == other.port
    }
}

fn canonical_host(host: &str) -> String {
    host.parse::<IpAddr>().map_or_else(
        |_| host.trim_end_matches('.').to_ascii_lowercase(),
        |address| address.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};

    use super::Authority;

    #[test]
    fn authority_parser_rejects_ambiguous_and_missing_endpoints() {
        for value in [
            "user@example.com:80",
            "bad host:80",
            "example.com",
            "example.com:0",
        ] {
            assert!(Authority::parse(value, None).is_err(), "accepted {value:?}");
        }
        assert!(Authority::from_host_port(String::new(), 80).is_err());
        assert!(Authority::from_host_port("example.com".to_string(), 0).is_err());
    }

    #[test]
    fn authority_identity_normalizes_host_spelling_but_not_ports() {
        let first = Authority::parse("EXAMPLE.com.:80", None).unwrap();
        let second = Authority::parse("example.com:80", None).unwrap();
        let other_port = Authority::parse("example.com:81", None).unwrap();
        assert!(first.same_endpoint(&second));
        assert!(!first.same_endpoint(&other_port));
    }

    #[test]
    fn ipv6_authorities_roundtrip_as_exact_socket_addresses() {
        let authority = Authority::from_host_port("2001:db8::1".to_string(), 443).unwrap();
        assert_eq!(authority.host(), "2001:db8::1");
        assert_eq!(authority.port(), 443);
        assert_eq!(
            authority.literal_address(),
            Some(SocketAddr::new(
                IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
                443,
            ))
        );
    }
}
