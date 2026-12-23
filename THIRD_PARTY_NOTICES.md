# Third-Party Notices

The workspace contains a separately identified Bubblewrap source component.
This file is a release gate and must be updated before additional
source-derived code or bundled binaries are distributed.

At minimum, the first source-derived release must account for:

- OpenAI Codex source-derived portions under the applicable Apache-2.0 terms;
- `crates/cageforge-bwrap/vendor/bubblewrap/` and binaries built from it under
  LGPL-2.1-or-later;
- all other bundled or vendored dependencies and their license texts.

Full third-party license texts should be stored under `licenses/` when they
are not already included with the corresponding source component.

The current repository includes the original LGPL-2.1 text at
`licenses/bubblewrap-COPYING`, and the source component retains its own
`COPYING`, `LICENSE`, copyright headers, README, and provenance record.

Bubblewrap upstream:
<https://github.com/containers/bubblewrap/tree/v0.13.1>

## Native launch resources

Cageforge publishes its native launchers in the platform crates and standalone
helper archives. Linux packages that carry Bubblewrap use the executable and
checksum from `cageforge-bwrap`. The corresponding source and license are
available in that crate and in the same release's source archive under
`crates/cageforge-bwrap/vendor/bubblewrap/`. Preserve this notice, the
[LGPL text](licenses/bubblewrap-COPYING) and the corresponding source when
redistributing the component.

## Windows ACL storage

The Windows backend and setup helper include [SQLite](https://sqlite.org/copyright.html),
which its authors have dedicated to the public domain. The Rust interface
and bindings, `rusqlite` and `libsqlite3-sys`, share the
[rusqlite MIT license](licenses/rusqlite-MIT). The binary record codec
`postcard` is available under Apache-2.0 or MIT.
