// SPDX-License-Identifier: Apache-2.0

//! The connector and range approvals use the same non-public address set.
//! The pairs are sorted, disjoint and inclusive. Adjacent reserved blocks
//! can share a pair because they have the same locality decision.

use super::NetworkPolicy;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const V4: &[(u32, u32)] = &[
    (0, 0x00ff_ffff),           // 0/8
    (0x0a00_0000, 0x0aff_ffff), // 10/8
    (0x6440_0000, 0x647f_ffff), // Shared address space
    (0x7f00_0000, 0x7fff_ffff), // Loopback
    (0xa9fe_0000, 0xa9fe_ffff), // Link-local
    (0xac10_0000, 0xac1f_ffff), // 172.16/12
    (0xc000_0000, 0xc000_0008), // Protocol assignments except
    (0xc000_000b, 0xc000_00ff), // 192.0.0.9 and 192.0.0.10
    (0xc000_0200, 0xc000_02ff), // Documentation
    (0xc058_6300, 0xc058_63ff), // 6to4 relay
    (0xc0a8_0000, 0xc0a8_ffff), // 192.168/16
    (0xc612_0000, 0xc613_ffff), // Benchmarking
    (0xc633_6400, 0xc633_64ff), // Documentation
    (0xcb00_7100, 0xcb00_71ff), // Documentation
    (0xe000_0000, u32::MAX),    // Multicast, reserved and broadcast
];

// IPv4-compatible and mapped forms, and the well-known NAT64 prefix.
// This includes :: and ::1 through the IPv4 0/8 check.
const EMBEDDED: [u128; 3] = [0, 0xffff << 32, 0x0064_ff9b << 96];

const V6: &[(u128, u128)] = &[
    (0x0064_ff9b_0001 << 80, (0x0064_ff9b_0002 << 80) - 1), // Local-use translation
    (0x0100 << 112, (0x0100 << 112) + (2 << 64) - 1),       // Discard-only and dummy
    // IETF assignments except PCP/TURN anycast, AMT, AS112-v6, ORCHIDv2 and DET.
    (0x2001 << 112, 0x2001_0001 << 96),
    ((0x2001_0001 << 96) + 4, (0x2001_0003 << 96) - 1),
    (0x2001_0004 << 96, (0x2001_0004_0112 << 80) - 1),
    (0x2001_0004_0113 << 80, (0x2001_0020 << 96) - 1),
    (0x2001_0040 << 96, (0x2001_0200 << 96) - 1),
    (0x2001_0db8 << 96, (0x2001_0db9 << 96) - 1), // Documentation
    (0x2002 << 112, (0x2003 << 112) - 1),         // 6to4
    (0x3fff << 112, (0x3fff_1000 << 96) - 1),     // Documentation
    (0x5f00 << 112, (0x5f01 << 112) - 1),         // Segment Routing SIDs
    (0xfc00 << 112, (0xfe00 << 112) - 1),         // ULA
    (0xfe80 << 112, u128::MAX),                   // Link-local, site-local and multicast
];

fn contains<T: Ord>(ranges: &[(T, T)], value: T) -> bool {
    let i = ranges.partition_point(|(_, end)| *end < value);
    ranges.get(i).is_some_and(|(start, _)| *start <= value)
}

pub(super) fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => contains(V4, v4.to_bits()),
        IpAddr::V6(v6) => {
            let value = v6.to_bits();
            if EMBEDDED.contains(&(value & !(u32::MAX as u128))) {
                contains(V4, value as u32)
            } else {
                contains(V6, value)
            }
        }
    }
}

impl NetworkPolicy {
    /// Visit non-public intervals intersecting an inclusive IP range.
    /// Approval checks split the range here before assessing local access.
    #[doc(hidden)]
    pub fn visit_non_public_ranges(
        first: IpAddr,
        last: IpAddr,
        mut visit: impl FnMut(IpAddr, IpAddr),
    ) {
        match (first, last) {
            (IpAddr::V4(lo), IpAddr::V4(hi)) => {
                intersect(V4, lo.to_bits(), hi.to_bits(), |a, b| {
                    visit(Ipv4Addr::from(a).into(), Ipv4Addr::from(b).into());
                });
            }
            (IpAddr::V6(lo), IpAddr::V6(hi)) => {
                let (lo, hi) = (lo.to_bits(), hi.to_bits());
                let mut emit = |a: u128, b: u128| {
                    visit(Ipv6Addr::from(a).into(), Ipv6Addr::from(b).into());
                };
                for base in EMBEDDED {
                    let end = base | u128::from(u32::MAX);
                    if base <= hi && lo <= end {
                        intersect(V4, lo.max(base) as u32, hi.min(end) as u32, |a, b| {
                            emit(base | u128::from(a), base | u128::from(b));
                        });
                    }
                }
                intersect(V6, lo, hi, emit);
            }
            _ => {}
        }
    }
}

fn intersect<T: Ord + Copy>(ranges: &[(T, T)], lo: T, hi: T, mut visit: impl FnMut(T, T)) {
    if lo <= hi {
        let first = ranges.partition_point(|(_, end)| *end < lo);
        for &(start, end) in &ranges[first..] {
            if start > hi {
                break;
            }
            visit(start.max(lo), end.min(hi));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_and_point_checks_match_the_previous_classifier() {
        for (lo, hi, width) in [
            (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::BROADCAST.into(), 32),
            (
                Ipv6Addr::UNSPECIFIED.into(),
                Ipv6Addr::from(u128::MAX).into(),
                128,
            ),
        ] {
            let ip = |n: u128| {
                if width == 32 {
                    IpAddr::V4(Ipv4Addr::from(n as u32))
                } else {
                    IpAddr::V6(Ipv6Addr::from(n))
                }
            };
            let value = |a| match a {
                IpAddr::V4(a) => u128::from(a.to_bits()),
                IpAddr::V6(a) => a.to_bits(),
            };
            let mut intervals = Vec::new();
            NetworkPolicy::visit_non_public_ranges(lo, hi, |a, b| {
                assert!(a <= b && intervals.last().is_none_or(|&(_, last)| last < a));
                intervals.push((a, b));
            });
            let check = |n| {
                let addr = ip(n);
                assert_eq!(is_non_public_ip(addr), reference(addr), "{addr}");
                let mut visited = false;
                NetworkPolicy::visit_non_public_ranges(addr, addr, |a, b| {
                    assert_eq!((a, b), (addr, addr));
                    visited = true;
                });
                assert_eq!(visited, reference(addr), "{addr}");
            };
            for (start, end) in intervals {
                for n in [value(start), value(end)] {
                    for bit in 0..width {
                        check(n ^ (1 << bit));
                    }
                    check(n.wrapping_sub(1));
                    check(n);
                    check(n.wrapping_add(1));
                }
            }
            let mut seed = 0xa21daee6d290dd85_u128;
            for _ in 0..8192 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                check(seed);
                for base in EMBEDDED {
                    check(base | u128::from(seed as u32));
                }
            }
        }
    }

    // Independent predicate from the point-only policy, including its
    // reserved-block exceptions. Check every boundary against this oracle.
    fn reference(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(address) => {
                let value = u32::from(address);
                address.is_loopback()
                    || address.is_private()
                    || address.is_link_local()
                    || address.is_unspecified()
                    || address.is_multicast()
                    || address.is_broadcast()
                    || (value & 0xff00_0000) == 0
                    || (value & 0xffc0_0000) == 0x6440_0000
                    || ((value & 0xffff_ff00) == 0xc000_0000
                        && !matches!(value, 0xc000_0009 | 0xc000_000a))
                    || (value & 0xffff_ff00) == 0xc000_0200
                    || (value & 0xffff_ff00) == 0xc058_6300
                    || (value & 0xfffe_0000) == 0xc612_0000
                    || (value & 0xffff_ff00) == 0xc633_6400
                    || (value & 0xffff_ff00) == 0xcb00_7100
                    || (value & 0xf000_0000) == 0xf000_0000
            }
            IpAddr::V6(address) => is_non_public_ipv6(address),
        }
    }

    fn is_non_public_ipv6(address: std::net::Ipv6Addr) -> bool {
        let segments = address.segments();
        address.is_loopback()
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_unique_local()
            || address.is_unicast_link_local()
            || address
                .to_ipv4()
                .is_some_and(|address| reference(IpAddr::V4(address)))
            // The globally routed NAT64 well-known prefix is safe only when its
            // embedded IPv4 destination is itself globally reachable.
            || well_known_nat64_ipv4(segments)
                .is_some_and(|address| reference(IpAddr::V4(address)))
            // IPv4-IPv6 translation local-use prefix.
            || matches!(segments, [0x64, 0xff9b, 1, _, _, _, _, _])
            // Discard-only address block.
            || matches!(segments, [0x100, 0, 0, 0, _, _, _, _])
            // Dummy IPv6 prefix.
            || matches!(segments, [0x100, 0, 0, 1, _, _, _, _])
            || is_non_public_ietf_protocol_assignment(segments)
            // 6to4 has no globally-reachable registry designation.
            || matches!(segments, [0x2002, _, _, _, _, _, _, _])
            // Documentation prefixes.
            || matches!(segments, [0x2001, 0x0db8, _, _, _, _, _, _])
            || matches!(segments, [0x3fff, 0x0000..=0x0fff, _, _, _, _, _, _])
            // Segment Routing SIDs.
            || matches!(segments, [0x5f00, _, _, _, _, _, _, _])
            // Deprecated site-local addresses can remain reachable inside a host
            // or organization even though new routers should not forward them.
            || (segments[0] & 0xffc0) == 0xfec0
    }

    fn well_known_nat64_ipv4(segments: [u16; 8]) -> Option<Ipv4Addr> {
        match segments {
            [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                let [first, second] = high.to_be_bytes();
                let [third, fourth] = low.to_be_bytes();
                Some(Ipv4Addr::new(first, second, third, fourth))
            }
            _ => None,
        }
    }

    fn is_non_public_ietf_protocol_assignment(segments: [u16; 8]) -> bool {
        if segments[0] != 0x2001 || segments[1] >= 0x0200 {
            return false;
        }
        !matches!(
            segments,
            // PCP and TURN anycast addresses.
            [0x2001, 0x0001, 0, 0, 0, 0, 0, 1..=3]
                // AMT.
                | [0x2001, 0x0003, _, _, _, _, _, _]
                // AS112-v6.
                | [0x2001, 0x0004, 0x0112, _, _, _, _, _]
                // ORCHIDv2 and Drone Remote ID entity tags.
                | [0x2001, 0x0020..=0x003f, _, _, _, _, _, _]
        )
    }
}
