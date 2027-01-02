# Cageforge specifications

For a first run, follow the [CLI example](https://github.com/m62624/cageforge/blob/main/README.md#start-with-the-cli).
Use these specifications to check what a setting permits, which systems support it
and what happens if a command fails.

## How do I run a command?

- [0018 · Rust](0018-cageforge-facade.md) — Build a sandbox, choose Session or OneShot and manage child processes.
- [0019 · CLI](0019-cageforge-cli.md) — Inspect a policy, run one command and interpret the exit status.
- [0020 · Java and Kotlin](0020-cageforge-java-binding.md) — Use the JVM binding and close native resources.
- [0021 · Python](0021-cageforge-python-binding.md) — Select a wheel, load a profile and manage a session.

## What can the command use?

- [0009 · TOML](0009-config-model.md) — Select a profile and resolve inherited and platform settings.
- [0008 · Commands](0008-command-model.md) — Set arguments, working directory, environment, streams and time limits. Compare [graphical applications and network modes](0008-command-model.md#graphical-applications).
- [0006 · Policy](0006-policy-model.md) — Grant file access, protect paths and limit network traffic.
- [0005 · Paths and destinations](0005-shared-path-and-network-target-semantics.md) — Compare native paths and validate resolved addresses.
- [0010 · Owner limits](0010-policy-composition.md) — Combine a request with independent limits on access and environment.
- [0003 · API responsibilities](0003-crate-api-audit.md) — Identify which layer validates a value and owns its errors.

## How do I change access or investigate a failure?

- [0025 · Approval](0025-dynamic-permission-escalation.md) — Review a change for one launch or for future commands in a session.
- [0022 · Saved decisions](0022-permission-store-management.md) — Inspect and revoke persistent grants.
- [0023 · Local connections](0023-local-ipc-capability.md) — Check access to Unix sockets and Windows named pipes.
- [0026 · Diagnostics](0026-structured-configuration-diagnostics.md) — Read an error report, capture a trace and interpret its limits.

## What does each system require?

- [0014 · Linux](0014-linux-backend-implementation.md) — Check kernel support, mounts and process isolation.
- [0015 · Bubblewrap](0015-bundled-bubblewrap.md) — Select a system executable or verify the bundled fallback.
- [0016 · Windows](0016-windows-backend-implementation.md) — Choose MXC or ACL, check compatibility and manage setup.
- [0017 · macOS](0017-macos-backend-implementation.md) — Check Seatbelt access and track descendants with launchd.
- [0024 · Loading programs on macOS](0024-macos-program-loading.md) — Run a program outside the system runtime.
- [0027 · Native helpers](0027-native-helper-distribution.md) — Locate, verify, prepare or remove platform tools.

## How does a backend enforce the policy?

- [0011 · Backend API](0011-backend-api-contract.md) — Check capabilities and bind a prepared request to a backend.
- [0012 · Native checks](0012-native-backend-safety-contract.md) — Verify files, connections and process ownership at launch.
- [0013 · Network proxy](0013-network-proxy.md) — Check each destination and limit connections and relays.

## How do I review or distribute a change?

- [0001 · Project charter](0001-project-charter-and-licensing.md) — Check scope, attribution and release requirements.
- [0002 · Source provenance](0002-source-provenance-and-file-headers.md) — Select the correct file header and notices.
- [0004 · Upstream review](0004-upstream-review-tool.md) — Compare a local checkout with the recorded revision.
- [0007 · Policy comparison](0007-codex-policy-audit.md) — Review the assumptions behind the portable policy model.
