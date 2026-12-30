# cageforge-java

## Ownership

Own JNI conversion in `src/lib.rs`, native handles in `src/handles.rs`, exception
mapping, Java and Kotlin APIs and packaged JAR resources.

## Boundaries

Use the shared Rust adapter for profile names and base paths. Leave backend
compatibility to the OS implementation. Do not depend on Python or the CLI.

- Keep the Kotlin facade callable from Java. Use explicit overloads where needed. Check
  generics, nullability, getters, enum names, duration conversions and exception
  categories from both languages.
- Keep `NativeBridge.java` internal to the package. Check each JNI signature against its
  Rust implementation. Do not expose native IDs to consumers.
- Retain the handle until each in-flight call returns. Test `AutoCloseable`, Java
  try-with-resources, Kotlin `use`, explicit close, repeated close and concurrent
  access. Keep blocking operations outside JVM monitors and registry locks.

## Verification

- Run the Gradle checks, including Java and Kotlin API tests, Checkstyle and ktlint.
  Compile and execute independent Java and Kotlin consumers against the packaged JAR.
  Check native loading and a typed denial in each.
- Exercise helper permissions and replacement, JVM numeric limits and a close
  operation while a native call is active.

Related specifications [0020](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
