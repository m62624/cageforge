# Specification 0001: Cageforge Project Charter and Licensing

Cageforge runs a command and its descendants under a native policy on
Linux, macOS or Windows. Start with the [CLI](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md)
to run a profile or the [Rust facade](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md) to embed it.
This charter defines the rights and responsibilities that apply when
changing or distributing Cageforge.

- Keep the public policy model independent of the host application.
- Record the origin and license of each imported component.
- Preserve upstream notices and identify local adaptations.

| File or module | Responsibility |
| --- | --- |
| [`NOTICE`](https://github.com/m62624/cageforge/blob/main/NOTICE) | Project attribution |
| [`THIRD_PARTY_NOTICES.md`](https://github.com/m62624/cageforge/blob/main/THIRD_PARTY_NOTICES.md) | Component licenses |
| [`UPSTREAM.md`](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) | Source and review records |

## Relationship to OpenAI Codex

The current implementation is independently authored in Cageforge. Its
portable sandbox design and security boundaries are reviewed against relevant
open-source code in the OpenAI Codex repository:

<https://github.com/openai/codex>

The behavioral reference areas include:

- `codex-rs/sandboxing`
- `codex-rs/linux-sandbox`
- `codex-rs/windows-sandbox-rs`
- `codex-rs/bwrap`
- `codex-rs/vendor/bubblewrap` for behavior comparison; the bundled source is
  taken directly from the Bubblewrap upstream project

Cageforge is not a fork of the Codex product and must not expose Codex as a
runtime dependency or as part of its public API. The current crates are
independent reimplementations with their own APIs and boundaries; they do not
contain copied Codex source. If a future crate copies or substantially adapts
an upstream file, the provenance and license rules in the [file header policy](https://github.com/m62624/cageforge/blob/main/specs/0002-source-provenance-and-file-headers.md) become
mandatory for that file.

Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

## Public naming and trademark policy

The public project and crate names are Cageforge. New public symbols should
not use `codex_`, `Codex`, or OpenAI product names unless a compatibility or
provenance reference is genuinely required.

References to OpenAI Codex are allowed and required in provenance and legal
documentation where they accurately describe the origin of derived code. They
must not be used as Cageforge branding or in a way that implies endorsement.

The following locations may contain the origin reference:

- `NOTICE`;
- `UPSTREAM.md`;
- `THIRD_PARTY_NOTICES.md`;
- source-file provenance headers for derived files;
- documentation sections that explain the project's origin.

## Provenance and upstream tracking

Every imported or substantially adapted source file must be traceable to an
upstream repository path and commit. The repository maintains an
`UPSTREAM.md` file containing:

- the upstream repository URL;
- the imported baseline commit;
- a mapping from upstream paths to Cageforge paths;
- the date of each reviewed upstream update;
- notes about material changes made during porting.

The Git repository should keep an `upstream` remote pointing at the original
Codex repository. Upstream updates are reviewed with Git diffs and then
ported manually into the independent Cageforge architecture. Automatic merges
must not be treated as a security or licensing review.

When a file is copied or substantially adapted, it must carry the applicable
upstream copyright and a prominent provenance notice. The exact required
templates and the distinction from independently authored code are defined in
`specs/0002-source-provenance-and-file-headers.md`. The adapted Apache-2.0
form is:

```text
Copyright 2025 OpenAI
SPDX-License-Identifier: Apache-2.0

Originally derived from OpenAI Codex.
Upstream repository: https://github.com/openai/codex
Upstream path: codex-rs/<exact/path>
Upstream commit: <full 40-character commit SHA>
Modified and reorganized for Cageforge.
```

New Cageforge code that is not source-derived should use only its Cageforge
SPDX header. The header must not claim Apache-2.0 for a file that contains
third-party code under a different license.

## Licensing policy

The intended license for Cageforge-authored code is Apache-2.0. Before the
first source-derived release, the repository must contain:

- a complete `LICENSE` file containing Apache License 2.0;
- a complete and accurate `NOTICE` file;
- `THIRD_PARTY_NOTICES.md` with attribution and license information for every
  bundled or source-derived third-party component;
- a `licenses/` directory for full third-party license texts when required;
- package-level `license`, `description`, `repository`, and `readme` metadata.

The Apache-2.0 obligations for derived Codex code include preserving relevant
copyright, patent, trademark, attribution, and NOTICE information, and marking
files that have been changed. Cageforge may add its own copyright notices and
may license its original additions under additional compatible terms, but it
must not remove or rewrite the applicable terms for derived portions.

If a release contains source-derived files, the root `NOTICE` must include an
attribution similar to:

```text
This project contains code derived from OpenAI Codex:
https://github.com/openai/codex

Copyright 2025 OpenAI.
The original code is licensed under the Apache License, Version 2.0.
The derived portions have been substantially refactored, renamed, and
reorganized for Cageforge.
This project is not affiliated with or endorsed by OpenAI.
```

The exact notice must be reviewed against the files actually included in each
release. Attribution that does not apply to a release should not be copied
into that release's notice.

## Third-party components

Third-party components must remain separately identified. In particular:

- bundled bubblewrap code is LGPL-2.1-or-later and must retain its own
  license, copyright, source, and distribution obligations;
- transitive dependencies must be inventoried before producing binary
  distributions or vendored source archives.

The Linux backend prefers a system bubblewrap when practical and falls back to
the separately built `cageforge-bwrap` resource. If Cageforge ships a bundled
bubblewrap binary or compiles bubblewrap sources into a helper, the release
process must include the corresponding LGPL source and notices. Cageforge must
never represent bundled bubblewrap as wholly Apache-2.0 code.

## Architecture

The [Rust facade](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md), [CLI](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md), [JVM](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md) and [Python](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md) adapters use one
[policy model](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md) and [command model](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md). The [composer](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md) applies the host
ceiling. The [backend API](https://github.com/m62624/cageforge/blob/main/specs/0011-backend-api-contract.md) binds preparation to one backend. Only a
native backend can install and confirm the OS boundary.

A policy can request restricted, unrestricted or externally owned access.
An owner identity alone cannot prove external enforcement. Unsupported
restrictions fail before the command starts. Each launch owns its child,
descendants, timeout, network resources and cleanup.

## Release and repository gates

No source-derived code should be published until all of the following are
complete:

1. The provenance mapping identifies the source path and baseline commit.
2. The applicable LICENSE, NOTICE, and third-party texts are present.
3. A license inventory has been reviewed for both source and binary releases.
4. Public APIs contain no accidental Codex-specific types or names.
5. Linux, macOS, and Windows CI cover the supported backend paths.
6. Security-sensitive changes have tests for both allowed and denied actions.
7. Package metadata and crate dependencies pass `cargo package --list` and
   `cargo publish --dry-run` when crates.io publication is intended.
8. The release notes identify material upstream-derived changes.

Git dependencies are acceptable during development. A crates.io release must
not rely on unpublished path-only or external Git dependencies; dependencies
intended for publication must have a publishable version strategy.

## Importing source

Each import must be accompanied by an
upstream commit reference, a file-level modification notice where applicable,
and a review of the exact licenses that apply to that import. The project
must respect the original authors and licenses while remaining an independent
library with its own API, crate names, architecture, and documentation.
