# Windows named-peer proxy experiment

The Windows Sandbox run of `laptop_confined_proxy_protocols` passed the HTTP CONNECT and SOCKS5 allow and deny cases on 2026-12-07. The client used the real Windows runner. The parent verified Job membership before resuming it. The live client token had seven restricting SIDs.

The listener and client run under the same sandbox account in separate AppContainers. The listener starts with core environment variables from that account. The gateway checks a fixed test policy and resolver. A loopback origin returns a run-specific marker for the allowed domain. The test verifies two successful resolutions and zero resolutions for denied requests. The fixture client sends a private run marker before the proxy protocol. Standard proxy clients, external destinations and concurrent route ownership still require integration and native validation.

## Reconstruct the experiment

1. Make a separate source checkout at `1210a4e03310d185e6287b13f6b06e7961c80384` named `src`. Apply `verified-prototype.patch` inside it with `git apply --binary`.
2. Place `gateway` beside that checkout. Build it for `x86_64-pc-windows-gnu` and strip the result to `peer-http.exe`. The runner pins the exact image length and SHA-256. A rebuild with a different toolchain requires reviewing and repinning the test helper.
3. Build `observe.c` with `spec.h` as a Unicode Windows executable named `launcher.exe`, linked against IP Helper, Userenv, Advapi32 and Winsock. Cross-build the Windows backend test with bundled helpers and the supplied Rust compiler wrapper for guest paths.
4. Place the executables listed in `native-sha256.txt` beside the PowerShell scripts in the PR56 guest mapping. The manifest records the exact files used in the passing run. Run `check.cmd` manually inside Windows Sandbox.

The patch includes diagnostic branches for the fixed fixture. Keep it out of release builds. The production design must bind an accepted client to its authorised route, enforce the caller's effective policy at the gateway, and preserve process and profile cleanup on cancellation.
