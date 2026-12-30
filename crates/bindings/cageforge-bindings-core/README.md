# cageforge-bindings-core

The [Python](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md) and [JVM](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md)
packages share this internal Rust library. It builds profiles through the
[facade](https://docs.rs/cageforge/latest/cageforge/) and consumes each grant once, even when
several managed references point to it. Cargo links it into each package.

Run `cargo test --locked -p cageforge-bindings-core` from the checkout.
See [managed applications](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#managed-applications)
for the boundary between the adapter and Rust.
