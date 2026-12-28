# CI and release checks

Read the [CI guide](https://github.com/m62624/cageforge/blob/main/ci/README.md)
before changing job selection, cache keys or package handoffs.

## Routing and evidence

- Keep job selection in `ci/routing/changes.py` and host mappings in
  `ci/routing/matrices.py`. Test mixed changes and both sides of a rename.
- Require every selected job and matrix entry. Keep the three Windows PSEC
  checks together. A skipped, cancelled or abandoned check cannot pass the gate.
- Test ACL maintenance with small fixtures in the existing Windows jobs.
  Cover SQLite migrations and scheduling on Server. Use PSEC setup for
  settings and upgrades, `psec::` backend tests for live command isolation
  and integration for concurrent Rust, Python and JVM clients. Run full
  load tests in Windows Sandbox.
- Reuse a PR result only when the verifier confirms the base, head, merged
  tree and both evidence checks. Run full CI for each release candidate.

## Dependency caches

- Only trusted runs on `main` save shared Rust caches. Match the reader's
  runner, Rust toolchain, target, build settings and cache paths.
- Keep warming independent for each host and target. Skip the download and
  build on an exact hit. Restore compatible dependencies on a partial hit.
  A failed or missing warm run must never block CI or publication.
- Build release packages from the verified candidate. Check the revision,
  version, target and digests before reusing a helper bundle.

## Publication

- Require the verified draft, complete package inventory and Cargo dry run
  before any registry upload. Keep all three uploads independent after that
  gate. Publish the GitHub release only after all three succeed.
- Run `actionlint`, the affected routing tests and the release checks in
  `ci/README.md`. For cache changes include `python3 ci/routing/test-warm-cache.py`
  with the same PyYAML version as the metadata checks. Test failure and retry.
