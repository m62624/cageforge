# cageforge-python

## Ownership

Own the PyO3 boundary in `src/lib.rs`, Python exceptions, interpreter state,
stubs and the installed wheel. Keep helper selection in `src/helpers.rs`.

## Boundaries

Use the shared Rust adapter for profile names and base paths. Require neither JNI
nor the CLI. Prefer an explicit helper set, then `CAGEFORGE_NATIVE_DIR`, then
the wheel. Verify wheel licenses as package contents. A directory override uses
the same rules as a directory selected through the API.

- Keep PyO3 exports, the public package, `__all__`, `py.typed` and generated stubs
  consistent. Test imports, constructors, properties, enum values and exceptions at
  runtime.
- Release the interpreter with `Python::detach` for blocking native work. Translate the
  typed result after reattachment. Keep shared state safe in free-threaded builds.

## Verification

- Generate `python/cageforge/_cageforge.pyi` with `stub_gen`. Fix the declaration or
  generator instead of editing the output. Check the regenerated diff, strict mypy,
  stubtest, Ruff and pytest. Cover the public surface in `tests/test_contract.py`.
- Install the actual wheel outside the source tree. Test supported standard and
  free-threaded interpreters. Check the source package separately. Verify helper
  resources and native targets against the distribution contract.
- Test both abi3 and free-threaded wheels with an override, a damaged helper
  and a blocked call that another thread cancels.

Related specifications [0021](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
