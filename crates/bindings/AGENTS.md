# Cageforge bindings

Read the root instructions, Specifications 0018, 0020, 0021, 0022 and 0025–0027, and the
contract for the feature. Apply the shared rules to both adapters. Use the language
sections below for package-specific checks.

## Shared contract

- Start with the public Rust use case. Identify the input, defaults, result, ownership,
  errors, platform requirements and observable effects. Classify new and changed public
  items in the capability inventory.
- Expose every runtime operation directly in Python, Java and Kotlin. A complex policy
  option can use the same TOML in all languages. Test the option from a string and a
  file. Never require a CLI subprocess, a Rust extension written by the user or a
  private API.
- Keep policy, validation, approval and launch behavior in Rust. Use the private workspace
  crate `cageforge-bindings-core` for managed ownership. It depends only on the
  public facade for sandbox operations. Keep PyO3 and JNI focused on
  conversion, lifetime and error mapping. Never grant a capability absent from the
  public Rust contract.
- Route Windows ACL maintenance through `WindowsSetup`. Keep settings immutable
  and preserve the original revision across edits. Test stale updates, typed
  diagnostics and the same values in both packaged bindings. Leave migration,
  scheduling, coordination and recovery to the shared Windows backend.
- Distinguish a session change, a command from the profile template and an explicit
  argument vector. Preserve empty arguments, path identity, timeout units, byte streams
  and absent values.
- Let the shared TOML loader normalize physical line endings before parsing and
  computing the default config digest. Test LF, CRLF and lone CR with the same
  host identity. Preserve explicit digests and all non-configuration bytes.
- Bind each grant to its reviewed target and scope. Use one consumption path across
  aliases and failed attempts. Keep request, grant, process and stream lifetimes
  independent where the API promises this.
- Preserve typed error categories and available causes across the boundary. Validate
  inputs before native entry. Never expose a Rust panic, raw handle, magic success value
  or parsed stderr as public error handling.
- Retain each handle during active calls. Release it exactly once. Test concurrent use,
  close and cancellation. Do not wait, call user code or re-enter the adapter under a
  shared lock.
- Derive exception codes and categories from the structured Rust report when available.
  Test that getters and JSON agree, with and without a TOML source.
- Compare equivalent Rust, Python, Java and Kotlin scenarios on the same backend. Assert
  the expected operation and its denial. Include an observable control, such as a known
  file marker. A matching method name is insufficient.

## Python

- Keep PyO3 exports, the public package, `__all__`, `py.typed` and generated stubs
  consistent. Test imports, constructors, properties, enum values and exceptions at
  runtime.
- Release the interpreter with `Python::detach` for blocking native work. Translate the
  typed result after reattachment. Keep shared state safe in free-threaded builds.
- Generate `python/cageforge/_cageforge.pyi` with `stub_gen`. Fix the declaration or
  generator instead of editing the output. Check the regenerated diff, strict mypy,
  stubtest, Ruff and pytest. Cover the public surface in `tests/test_contract.py`.
- Install the actual wheel outside the source tree. Test supported standard and
  free-threaded interpreters. Check the source package separately. Verify helper
  resources and native targets against the distribution contract.

## Java and Kotlin

- Keep the Kotlin facade callable from Java. Use explicit overloads where needed. Check
  generics, nullability, getters, enum names, duration conversions and exception
  categories from both languages.
- Keep `NativeBridge.java` internal to the package. Check each JNI signature against its
  Rust implementation. Do not expose native IDs to consumers.
- Retain the handle until each in-flight call returns. Test `AutoCloseable`, Java
  try-with-resources, Kotlin `use`, explicit close, repeated close and concurrent
  access. Keep blocking operations outside JVM monitors and registry locks.
- Run the Gradle checks, including Java and Kotlin API tests, Checkstyle and ktlint.
  Compile and execute independent Java and Kotlin consumers against the packaged JAR.
  Check native loading and a typed denial in each.

## Delivery

- Keep the first run and common recovery steps in each language. Link to the shared
  contract for detailed rules. Check examples against the installed wheel or JAR.
  Verify Python help and type hints, and check Java overloads in the Javadoc JAR.
- Use the existing target catalog and staging tools in `ci/dist/`. Verify packaged
  resources independently with `check-binding-resources.py`. Keep one verified resource
  set for each shipped target. Check release bundles separately from local packages.
- Update docs, examples, generated artifacts and tests with the API change. Record a
  missing runner as missing evidence. A binding change is incomplete while a supported
  user operation lacks an equivalent route or a required test.
