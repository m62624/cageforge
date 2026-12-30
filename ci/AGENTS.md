# CI and release checks

Read the [CI guide](https://github.com/m62624/cageforge/blob/main/ci/README.md)
before changing job selection, cache keys or package handoffs.

## Crate boundaries

- Keep the direct dependency rules and test exceptions in
  [crate_boundaries.py](https://github.com/m62624/cageforge/blob/main/ci/checks/crate_boundaries.py).
  Document why an edge belongs there. Change the rule and a negative fixture in
  `ci/checks/test-crate-boundaries.py` together. Never infer permission from the graph.
- Run the offline metadata and instruction checks in `changes` before routing,
  including instructions-only and reused trees. Require the step outcome at the
  gate. Inspect the active CLI dependency graph on the selected target with the
  build's features after dependencies are available. Test platform code separately.
- A change to `AGENTS.md` alone needs only the lightweight checks. When moving
  files, verify both sides of the rename, mixed routes and the `PACKAGING` patterns.
  Keep selection, workflow conditions and gate tests in sync. Show that missing
  evidence or a skipped required step fails before accepting a new route.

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
