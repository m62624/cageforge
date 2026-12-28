> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-path

Compare paths by component with the same rules as [Cageforge](https://github.com/m62624/cageforge).
To give a command access to a path, use the [Rust facade](https://docs.rs/cageforge/latest/cageforge/#select-paths).

## Check a directory name

`reports` and `reports-old` are separate directories even though their names share a prefix.
[`is_within`](https://github.com/m62624/cageforge/blob/main/specs/0005-shared-path-and-network-target-semantics.md#shared-path-contract) compares path components without following links.

```rust
use cageforge_path::{contains_parent_traversal, is_within};
use std::path::Path;

let root = Path::new("reports");
assert!(is_within(Path::new("reports/june.csv"), root));
assert!(!is_within(Path::new("reports-old/june.csv"), root));
let escape = Path::new("reports/../private");
assert!(contains_parent_traversal(escape));
assert!(!is_within(escape, root));
```

## Compare paths for another system

Use `PlatformPathKey` when a configuration file contains paths for more than one system.
The selected syntax applies even if your application runs on another system.

```rust
use cageforge_path::{PathDialect, PlatformPathKey};

let win = |name| PlatformPathKey::new(name, PathDialect::Windows);
let posix = |name| PlatformPathKey::new(name, PathDialect::Posix);
assert_eq!(win(r"C:\Reports\June.csv"), win("c:/reports/june.csv"));
assert_ne!(posix("/Reports/June.csv"), posix("/reports/june.csv"));
```
