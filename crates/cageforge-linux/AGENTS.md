# cageforge-linux

## Ownership

Select and probe Bubblewrap in `src/bwrap.rs`. Declare Linux launch resources in
`src/helpers.rs`. Enforce mounts, kernel restrictions and process ownership.
Classify Linux errors in `src/diagnostic.rs`.

## Boundaries

Only cageforge-bwrap builds the bundled C source. Package adapters own wheel and JAR
contents. Keep the system launcher probe separate from helper integrity. Fail if the
host cannot enforce the policy. Never run the command outside the sandbox.

## Verification

Run the native Linux suite in QEMU with the system launcher and the bundled
fallback. Cover unavailable mechanisms, helper verification, file masks, aliases,
excluded paths, network denials, timeout and process tree cleanup. Check positive
controls as well as refusals.

Related specifications [0014](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md) · [0015](https://github.com/m62624/cageforge/blob/main/specs/0015-bundled-bubblewrap.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
