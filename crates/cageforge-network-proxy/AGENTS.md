# cageforge-network-proxy

## Ownership

Keep gateway configuration available without the runtime feature. Implement routed
HTTP, CONNECT and SOCKS5, DNS resolution, connection limits and relay accounting in
the runtime. Recheck each exact selected address in `src/connect.rs` before
connecting.

## Boundaries

Enforce the composed network policy. Do not grant requests, alter destination
permissions or install OS components. The backend owns the isolated route. Apply
gateway limits only to traffic routed through the gateway.

## Verification

Run `cargo test -p cageforge-network-proxy` with and without default features. Test
allowed and denied addresses, changes before connect, resource limits, cancellation
and connection cleanup after either peer disconnects.

Related specifications [0013](https://github.com/m62624/cageforge/blob/main/specs/0013-network-proxy.md) · [0025](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md).
