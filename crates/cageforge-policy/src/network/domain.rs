// SPDX-License-Identifier: Apache-2.0

//! Parse and normalize domain patterns, literals and port qualifiers.

use super::{DomainMatcher, PolicyError};
use globset::{GlobBuilder, GlobMatcher};
use std::net::IpAddr;

pub(super) enum Target {
    Address(IpAddr),
    Text(String),
}

pub(super) fn rule_host(
    raw: &str,
    qualified: bool,
) -> Result<(String, DomainMatcher), PolicyError> {
    if !raw.contains('/') {
        let host = normalize_domain_pattern(raw)?;
        let matcher = compile_domain_matcher(&host)?;
        return Ok((host, matcher));
    }
    let invalid = || PolicyError::InvalidDomainPattern {
        pattern: raw.into(),
    };
    let inner = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
    let (address, bits) = inner.unwrap_or(raw).split_once('/').ok_or_else(invalid)?;
    let ip = address.parse::<IpAddr>().map_err(|_| invalid())?;
    if inner.is_some() != (ip.is_ipv6() && qualified) || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let len = bits.parse::<u8>().map_err(|_| invalid())?;
    let aligned = match ip {
        IpAddr::V4(v) if len <= 32 => v.to_bits().trailing_zeros() >= 32 - u32::from(len),
        IpAddr::V6(v) if len <= 128 => v.to_bits().trailing_zeros() >= 128 - u32::from(len),
        _ => return Err(invalid()),
    };
    if !aligned {
        return Err(PolicyError::CidrHostBits);
    }
    Ok((format!("{ip}/{len}"), DomainMatcher::Prefix(ip, len)))
}

pub(super) fn normalize_domain_pattern(raw: &str) -> Result<String, PolicyError> {
    let invalid_syntax = raw.is_empty()
        || raw.contains("://")
        || raw.contains('/')
        || raw.contains('#')
        || raw.chars().any(char::is_whitespace)
        || raw.chars().any(char::is_control);
    if invalid_syntax {
        return Err(PolicyError::InvalidDomainPattern {
            pattern: raw.to_string(),
        });
    }

    let (prefix, remainder) = if let Some(remainder) = raw.strip_prefix("**.") {
        ("**.", remainder)
    } else if let Some(remainder) = raw.strip_prefix("*.") {
        ("*.", remainder)
    } else {
        ("", raw)
    };
    let remainder = normalize_host(remainder).ok_or_else(|| PolicyError::InvalidDomainPattern {
        pattern: raw.to_string(),
    })?;
    let pattern = if prefix.is_empty() {
        remainder
    } else {
        format!("{prefix}{remainder}")
    };
    if valid_domain_pattern(&pattern) {
        Ok(pattern)
    } else {
        Err(PolicyError::InvalidDomainPattern {
            pattern: raw.to_string(),
        })
    }
}

pub(super) fn parse_target(raw: &str) -> Result<(Target, Option<u16>), PolicyError> {
    let (host, qualifier) = split_port(raw.trim());
    let invalid = || PolicyError::InvalidDomainPattern {
        pattern: raw.to_string(),
    };
    let port = qualifier
        .map(|value| parse_port(value).ok_or_else(invalid))
        .transpose()?;
    // Keep an unscoped IP numeric all the way through prefix and port
    // lookup. Scoped literals retain the spelling needed by exact rules.
    let literal = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if (literal.as_bytes().first().is_some_and(u8::is_ascii_digit) || literal.contains(':'))
        && let Ok(ip) = literal.parse()
    {
        return Ok((Target::Address(ip), port));
    }
    let host = normalize_domain_pattern(host)?;
    if !valid_concrete_host(&host) {
        return Err(invalid());
    }
    Ok((Target::Text(host), port))
}

pub(super) fn split_port(raw: &str) -> (&str, Option<&str>) {
    if let Some((host, port)) = raw.rsplit_once("]:")
        && host.starts_with('[')
        && host.contains(':')
    {
        return (&raw[..host.len() + 1], Some(port));
    }
    if let Some((host, port)) = raw.split_once(':')
        && !port.contains(':')
    {
        return (host, Some(port));
    }
    (raw, None)
}

fn parse_port(value: &str) -> Option<u16> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(super) fn parse_port_range(value: &str) -> Option<std::ops::RangeInclusive<u16>> {
    let (first, last) = value.split_once('-').unwrap_or((value, value));
    let (first, last) = (parse_port(first)?, parse_port(last)?);
    (first <= last).then_some(first..=last)
}

fn normalize_host(host: &str) -> Option<String> {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Some(ip) = normalize_ip_literal(inner)
    {
        return Some(ip);
    }
    if host.contains(':') {
        return normalize_ip_literal(host);
    }
    Some(normalize_dns_host_or_ip_literal(host))
}

fn normalize_dns_host_or_ip_literal(host: &str) -> String {
    let host = host.trim_end_matches('.');
    if let Some(ip) = normalize_ip_literal(host) {
        return ip;
    }
    host.to_ascii_lowercase()
}

fn normalize_ip_literal(host: &str) -> Option<String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    for delimiter in ["%25", "%"] {
        if let Some((ip, scope)) = host.split_once(delimiter)
            && let Ok(address) = ip.parse::<std::net::Ipv6Addr>()
            && !scope.is_empty()
            && scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Some(format!("{address}%{scope}"));
        }
    }
    None
}

pub(super) fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    host.split_once('%').map_or_else(
        || host.parse().ok(),
        |(address, _scope)| address.parse().ok(),
    )
}

fn valid_domain_literal(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.contains('*')
        && !pattern.contains('?')
        && (!pattern.contains(':') || normalize_ip_literal(pattern).is_some())
}

fn valid_domain_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if pattern.contains(':') || pattern.contains('%') {
        return valid_domain_literal(pattern);
    }
    let suffix = pattern
        .strip_prefix("**.")
        .or_else(|| pattern.strip_prefix("*."))
        .unwrap_or(pattern);
    !suffix.is_empty()
        && suffix.split('.').all(|label| {
            !label.is_empty()
                && label.chars().all(|character| {
                    !character.is_whitespace()
                        && !character.is_control()
                        && !matches!(character, ':' | '%' | '@')
                })
        })
}

fn valid_concrete_host(host: &str) -> bool {
    if parse_ip_literal(host).is_some() {
        return true;
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
        })
}

pub(super) fn compile_domain_matcher(pattern: &str) -> Result<DomainMatcher, PolicyError> {
    if let Some(ip) = parse_ip_literal(pattern) {
        return Ok(DomainMatcher::Literal(ip));
    }
    // ASCII host names need no glob engine. Retain globset for pattern
    // metacharacters and its case folding for non-ASCII names.
    if pattern.is_ascii() && valid_concrete_host(pattern) {
        return Ok(DomainMatcher::Host);
    }
    if pattern == "*" {
        return Ok(DomainMatcher::Any);
    }
    if let Some(suffix) = pattern.strip_prefix("**.") {
        return Ok(DomainMatcher::Suffix {
            labels: compile_domain_labels(suffix, pattern)?,
            include_apex: true,
        });
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return Ok(DomainMatcher::Suffix {
            labels: compile_domain_labels(suffix, pattern)?,
            include_apex: false,
        });
    }
    let matcher = GlobBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .map_err(|_| PolicyError::InvalidDomainPattern {
            pattern: pattern.to_owned(),
        })?
        .compile_matcher();
    Ok(DomainMatcher::Full(matcher))
}

fn compile_domain_labels(suffix: &str, pattern: &str) -> Result<Vec<GlobMatcher>, PolicyError> {
    suffix
        .split('.')
        .map(|label| {
            GlobBuilder::new(label)
                .case_insensitive(true)
                .build()
                .map(|glob| glob.compile_matcher())
                .map_err(|_| PolicyError::InvalidDomainPattern {
                    pattern: pattern.to_owned(),
                })
        })
        .collect()
}
