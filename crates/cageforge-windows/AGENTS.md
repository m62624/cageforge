# cageforge-windows

## Ownership

Read the root instructions and Specification 0016. Use its compatibility table for each
effective policy. Apply the shared native review rule to the affected engine. Consult
the matching upstream implementation and the shared backend and child contracts before
changing behavior.

Keep engine selection and compatibility in `src/backend.rs` and `src/mxc.rs`.
Own the helper pair, setup, ACL coordination and recovery, PSEC and typed Windows
failure classification. Use the shared helper manager for trust and storage.

## Boundaries

The composer supplies requirements across every ceiling. Check these when preparing
a profile and again at native handoff, including for callers using this crate directly.
Leave TOML profile selection, grants and CLI recovery commands to their callers.

## Select and verify the engine

- Select one engine before policy checks. Auto chooses MXC on a supported host and ACL
  on a host without support. A failed probe, invalid policy or failed launch stops the
  operation. Do not switch engines after failure.
- Keep explicit choices strict. Only setup can select both. Verify actual support and
  report the selected engine. Status and doctor inspect state without installing,
  repairing or deleting it.
- Keep IP policy, named pipes, Unix sockets, private Temp, stream modes and existing
  file permissions distinct. Check their combination before launch. Never enable a
  second capability to make the first one work.

## ACL

- Verify owner, installed helpers, account identity, restricted token, private desktop,
  Job and network controls. Keep the verified firewall and WFP boundary. Reject an
  invalid setup. Never substitute the caller's token.
- Authenticate the runner. Use the typed bootstrap and runner protocol. Use a reserved
  exit status only for a failure before the authenticated transport is available. Keep
  process output separate.
- Pin each managed object. Reject unsafe materialization and retain marker, nonce, owner
  and directory identity checks. Check final path, volume, file identity, descriptor and
  relevant protection flags on the same handle. Reject unsafe reparse or identity
  changes. Do not infer ownership from a path prefix.
- Coordinate runtime mutation, pruning and uninstall. Respect session and child leases.
  Record durable intent before mutation. Verify the result before retiring the record.
  Recover interrupted work before deleting any authority it needs.
- Apply the verified recovery rules in 0016 for missing or recreated objects. Never
  restore an old descriptor to a replacement by name. Preserve unrelated entries, new
  files, shared grants and materialized objects whose ownership is uncertain.
- On uninstall, retain unresolved object records and dependent ancestors in the
  protected recovery journal. Retry with the original identities. Keep project
  pruning strict. Recovery must preserve the live installation. Discard must
  touch only verified archives. Stop on corrupt state, unresolved ACL writes,
  live children or unverified setup identities. Test the report and host state.
- Recheck shared state and filesystem changes before using cached metadata. Test policy
  changes on overlapping roots, interrupted cleanup, retry and idempotent removal.
- Keep automatic maintenance local to the verified ACL installation. Preserve
  migration grace, original descriptors and saved recovery records. Pin running
  policies under the mutation lock. Yield to foreground work and test an active
  Session and OneShot with a shared path while an unrelated policy expires.
  Match both identity and native path across compact and mutable indexes.
  Verify the entire checkpoint before retiring durable intent.

## MXC

- Enforce command deadlines from launch, including while the caller does not poll.
  MXC SDK 1.3 checks the timeout in blocking `wait` only. Test polling, delayed waits,
  explicit termination and normal exit. Report timeout only after confirmed termination.
- Use the verified ProcessContainer interface under the current user. Validate the
  effective policy and existing NTFS rights. Reject unsupported patterns. Do not augment
  DACLs or open the ACL journal for an ordinary MXC command.
- Reopen and recheck relevant paths. Keep private grants separate. Do not cache file
  contents or retain file handles across MXC commands.
- Offline and Direct do not require an ACL account. For Proxy verify the installed
  runner, receiver and firewall rule. Start a new broker per command in its own
  kill-on-close Job before calling the SDK. Keep the SDK's UI isolation enabled.
  Do not create ACL accounts for an MXC-only installation.

## Ownership and routes

- Verify the suspended launch before resume. Transfer only intended handles. Keep parent
  pipe endpoints alive and close transferred copies at the documented boundary. Keep
  desktop and station handles private. Test EOF and simultaneous streams.
- Keep the owned process tree, desktop, effective policy, receiver, gateway and leases
  alive as required by the engine. On failed startup, wait or teardown, retain recovery
  ownership until termination is confirmed.
- Attribute each proxy connection to exactly one live route. On both engines verify
  the client's package SID and membership in the command's Job. For MXC pin the
  SDK process and establish a separate Job before the workload can start children.
  Never put the caller in that Job or rely on a PID alone. Keep receiver identity
  separate from client identity. Test descendants, including with private Temp.
- Preserve process and connection identity checks, bounded handshakes and the final
  address check. Reject ambiguous or stale routes. Join the last listener outside the
  ownership lock. Test concurrent policies and cleanup.

## Verification

- Check a glob only in a ceiling, combined glob and IPC errors, each stream triple,
  and setup with each engine. Distinguish an unknown project from a busy journal
  or failed restore. Verify that failed recovery preserves the necessary records.

- Run the affected public tests on an ACL host and an MXC-capable host as applicable.
  Verify the actual selected engine. Include allowed and denied actions, setup
  composition, process lifetime and recovery.
- Follow the feature, architecture and native job requirements in `ci/README.md` and the
  workflow. Keep the Windows setup, backend and integration gates linked. Include the
  explicit MXC check before ACL setup.
- Update Specification 0016 and its regression coverage when behavior changes. A
  successful build or installation alone does not demonstrate enforcement.

Related specifications [0016](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md) · [0026](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
