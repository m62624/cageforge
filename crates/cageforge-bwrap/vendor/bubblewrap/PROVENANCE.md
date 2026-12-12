# Bubblewrap source provenance

This directory contains the unmodified source files required to build the
Bubblewrap executable used by Cageforge.

- Upstream repository: <https://github.com/containers/bubblewrap>
- Upstream tag: [v0.13.1](https://github.com/containers/bubblewrap/releases/tag/v0.13.1)
- Upstream commit: [`362936aea0d5c6e70f7af75d2d44b5a914cb4ba2`](https://github.com/containers/bubblewrap/commit/362936aea0d5c6e70f7af75d2d44b5a914cb4ba2)
- License: LGPL-2.1-or-later
- Local changes: none

The source files retain their upstream copyright and SPDX headers. The source
snapshot includes `chroot_realpath.c` and `safe_openat.c`, which upstream
uses during filesystem setup. The full license text is
`COPYING`; `LICENSE` and `COPYING.LIB` are the corresponding upstream license
aliases. This third-party source is not Cageforge Apache-2.0 code.
