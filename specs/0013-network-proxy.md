# Specification 0013: Network Proxy

Use `GatewayConfig` to set connection and relay limits for routed HTTP,
CONNECT and SOCKS5 traffic. The backend establishes the route. The gateway
checks each destination before connecting. These limits apply only to
traffic that passes through the gateway.

- Authenticate ingress when required. Bind each route to its launch.
- Resolve once and authorize the exact address before each connection.
- Release the task registry lock before abort or join.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-policy-compose/budget.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/budget.rs) | Shared session counters and connection permits |
| [`cageforge-network-proxy/gateway.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-network-proxy/src/gateway.rs) | Runtime and shutdown |
| [`cageforge-network-proxy/connect.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-network-proxy/src/connect.rs) | Address checks |
| [`cageforge-network-proxy/http.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-network-proxy/src/http.rs) | HTTP forwarding and tasks |
| [`cageforge-network-proxy/socks5.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-network-proxy/src/socks5.rs) | SOCKS5 framing |
| [`cageforge-network-proxy/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-network-proxy/src/error.rs) | Configuration and gateway failures |

## Public API shape

The public API consists of these concepts:

```text
GatewayConfig
  ├── handshake timeout
  ├── DNS timeout
  ├── one connect deadline shared by all candidates in a DNS snapshot
  ├── upstream response-header timeout
  ├── relay idle timeout
  ├── maximum concurrent connections
  ├── maximum HTTP requests per ingress connection
  ├── maximum addresses in one DNS snapshot
  ├── HTTP/1 parser buffer size
  └── optional relay byte limit

NetworkResolver
  └── resolve(host, port) -> all SocketAddr values

SystemResolver
  └── system-configured cancellable DNS implementation

NetworkGateway<R>
  ├── new(effective_policy, resolver, config)
  ├── ingress_key() -> GatewayIngressKey
  └── serve_connection(private_stream)
```

The resolver trait supports deterministic tests and applications with an
existing DNS boundary. It supplies candidates only. Capture all candidates
in one `ResolvedNetworkTarget`. Check the whole snapshot against the request
and every [owner limit](0010-policy-composition.md#independent-ceilings).
Authorize each chosen address immediately before connecting.

The gateway owns its policy and resource semaphore. It may be cloned only as
another handle to the same immutable enforcement instance. It must not expose
the effective policy, an unchecked outbound stream, or an API that connects by
hostname.

Every ingress stream begins with a versioned authentication frame containing
an unguessable per-gateway key. `GatewayIngressKey` may be cloned only to place
the same proof into trusted native bridge connections; its `Debug` output must
not reveal the secret. There is no public unauthenticated serve method. Native
filesystem permissions or loopback binding are defense in depth, not a
replacement for this handshake.

The canonical TOML adapter is
`[profiles.<name>.network.gateway]`. It maps positive millisecond and count
values through the public builders. A positive integer selects a relay byte
ceiling; the explicit string `"unlimited"` calls the named API that removes
it. Gateway fields inherit independently. The surrounding `network` section
sets requested access. Gateway settings cannot grant access or override
an owner limit. A ceiling cannot configure the gateway.

## Protocol contract

### HTTP forward proxy

Ordinary HTTP requests must use absolute-form URIs. The gateway parses them
with a maintained HTTP implementation, derives the host and port from the URI,
replaces ambiguous forwarding headers, converts the request target to
origin-form, and creates a new authorized upstream connection for every
request. Persistent ingress connections must not let a later request reuse an
earlier hostname authorization.

Request and response `Connection` nominations are parsed strictly before any
nominated hop-by-hop fields are forwarded. A malformed nomination rejects the
request or upstream response as a typed protocol failure; it must not cause a
nominated field to survive merely because the complete header value is not
valid ASCII. The frozen Codex baseline recorded in
[UPSTREAM.md](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) removes the malformed `Connection` field but can
retain a valid nominated field from that same value. Cageforge intentionally
fails closed instead.

Only `http` absolute-form requests are forwarded directly. HTTPS is carried
through `CONNECT`; unsupported schemes fail closed.

### HTTP CONNECT

The authority is validated before a success response is sent. DNS resolution,
policy authorization, and the exact outbound connect all complete first. The
gateway then returns success and relays only that checked stream.

### SOCKS5 CONNECT

The gateway supports version 5, no-authentication negotiation, and TCP
`CONNECT`. Unsupported authentication, commands, address types, malformed
lengths, and invalid UTF-8 domains receive a protocol failure. Domain requests
use the resolver; IPv4 and IPv6 literals create an exact one-address snapshot.

## Exact-address invariant

1. Parse one normalized host and port.
2. Resolve the name once or use one literal address.
3. Reject empty results and mismatched ports.
4. Build one `ResolvedNetworkTarget` containing every result.
5. Call `EffectiveNetworkPolicy::authorize_candidates` with the requested
   port. Check the complete snapshot in every layer before connecting.
6. Take the next exact authorization immediately before each attempt.
   Consume only its `AuthorizedSocketAddr` in the socket operation.
7. On a connection failure, try the next authorized address under the same
   deadline. Never resolve again inside the connector.

If any address violates private, loopback, link-local or domain policy,
reject the whole target.

The [CIDR rules](0006-policy-model.md#cidr-network-rules) apply to HTTP,
CONNECT and SOCKS5 CONNECT. A prefix grants access by IP. An allowed name
still needs its own authorization, and its answers need not fall inside an
allowed prefix. A CIDR deny in any layer rejects the entire DNS snapshot on
the matching port, even if the first address would work. A mapped IPv6
address also undergoes the IPv4 deny check. Preserve the original socket
address when connecting.

Reuse the prefix index with its immutable policy. Resolve and check each
new request independently, including on a persistent HTTP connection.
A policy denial returns HTTP 403 or SOCKS5 reply `0x02`.

## Resource and lifecycle contract

Secure defaults must bound parser buffers, concurrent connections, requests
per ingress connection, DNS snapshot size, DNS duration, total candidate
connect duration, response-header duration, relay inactivity, and transferred
bytes. Disabling the default relay-byte ceiling uses a named method rather than
an ambiguous `None` argument. A tunnel's idle deadline resets when a byte is
successfully transferred in either direction and expires after one complete
configured period without another transfer; periodic sampling must not extend
that bound to a second interval. HTTP request and response relays must enforce
the same deadline at the complete connection boundary. A pull-based body timer
alone is insufficient because downstream or upstream backpressure can stop the
HTTP runtime from polling that body; expiry must cancel the ingress and its
gateway-owned upstream tasks so a stalled peer releases its connection permit.

Connection handlers must be cancellation-safe. Dropping the future closes its
ingress and outbound streams. Native backend shutdown must stop accepting new
connections and wait for or cancel active handlers before deleting bridge
resources. Multiple gateway instances have independent immutable policies and
semaphores; no global mutable allowlist is permitted.

### Session limits

The session can limit total relayed bytes and simultaneous ingress connections
across all its gateways. Each gateway takes its meter from the effective
network policy. A new session starts with its own counters. Changing access,
replacing a gateway or approving a higher limit never resets those counters.
The gateway's own per-request, per-tunnel and connection limits still apply.

Count HTTP request and response body data together. For CONNECT and SOCKS5,
count tunnel bytes in both directions. Exclude HTTP headers, proxy handshakes
and proxy-generated errors. This counts payload admitted for forwarding.
It cannot measure data on the wire or bytes received by the peer.

Check the local relay limit first. Charge each frame or tunnel chunk against
the shared budget before forwarding it. Reject the whole chunk if it would
exceed the remaining allowance. A cancelled or failed write never refunds an
admitted chunk. Concurrent transfers cannot spend the same bytes twice.

Reserve one session slot when the native bridge hands a connection to
`NetworkGateway`, before gateway authentication. The native bridge has
separate admission checks before this point.
Release it on completion, cancellation, timeout or error. A lower connection
limit allows current handlers to finish. Admit new ones only below the limit.
Apply a lower byte limit to the next chunk, including on open streams.
If usage exceeds that limit, stop relaying payload. A higher limit allows
new commands to use the remaining bytes. Older gateways keep their original
maximum. Changing a limit grants no additional destinations.

## Errors

`GatewayError` must keep these failure classes distinguishable:

- unsupported effective mode;
- concurrency or request limit reached;
- a session connection or payload limit reached across gateways;
- handshake timeout;
- malformed or unsupported HTTP/SOCKS5 input;
- malformed upstream HTTP forwarding metadata;
- invalid authority;
- DNS timeout, failure, or empty result;
- policy denial or external ownership;
- outbound connect timeout or failure;
- relay timeout or byte-limit exhaustion; and
- ingress/upstream I/O failure.

Protocol responses may translate these errors to HTTP or SOCKS status codes,
but the Rust API must retain the typed cause where the connection lifecycle
can report it.
