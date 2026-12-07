# Windows proxy experiment with system curl

The Windows Sandbox run of `laptop_proxy_policy_and_route_mismatch` passed on 2026-12-07. The first connection used the real client token with an independently generated expected route SID. The parent verified that the launch SID was present and the other SID was absent. The listener dropped the connection before DNS. System curl then used HTTP CONNECT and SOCKS5 over four connections with the correct expected SID. Both requests for `allowed.test` returned the run-specific bytes from a loopback HTTP origin. The gateway denied `denied.test` before calling the resolver. Curl received HTTP 403 and SOCKS5 reply 0x02. The parent verified the suspended client’s Job membership. The observer counted seven restricting SIDs on the confined process.

The pinned listener runs in a separate AppContainer under the sandbox account. For each accepted socket it sends the local and peer ports over inherited private pipe handles to the runner. The parent checks the owning client’s restricting SIDs against the route registered for the launch. The gateway starts handling the socket only after a matching affirmative response. This fixture uses one policy, five sequential requests and a fixed local resolver. Separate coverage is needed for independently running routes, cancellation and production lifecycle.

The runner serializes a version 1.0 process security environment using the Windows PSEC schema and FlatBuffers. It binds the proxy to the named peer and loopback port, and derives the desktop and file capability names from the launch. Filesystem grant fields are absent from the serialized policy. All five connection cases passed with this representation.

## Reconstruct the experiment

1. Make a separate source checkout at `1210a4e03310d185e6287b13f6b06e7961c80384` named `src`. Apply `verified-prototype.patch` inside it with `git apply --binary`.
2. Place `gateway` beside that checkout. Build it for `x86_64-pc-windows-gnu` and strip the result to `peer-http.exe`. The runner pins the exact image length and SHA-256. A rebuild with a different toolchain requires reviewing and repinning the test helper.
3. Build `observe.c` with `spec.h` as a Unicode Windows executable named `launcher.exe`, linked against IP Helper, Userenv, Advapi32 and Winsock. Cross-build the Windows backend test with bundled helpers and the supplied Rust compiler wrapper for guest paths.
4. Place the executables listed in `native-sha256.txt` beside the PowerShell scripts in the PR56 guest mapping. The manifest records the exact files used in the passing run. Run `check.cmd` manually inside Windows Sandbox.

The patch contains the fixed experiment and its diagnostics. The previous fixture with a private client preface is available at `d5a16a1`. The tested gateway build uses the regular binary target. The older standalone protocol smoke test targets that earlier fixture.
