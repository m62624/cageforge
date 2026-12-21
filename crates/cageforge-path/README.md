> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-path

Compare paths by component with the same rules as [Cageforge](https://github.com/m62624/cageforge).
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check access to a real file.

## Check a directory name

A text prefix can match two different directories. Use `is_within` to check the components.

```rust
use cageforge_path::{contains_parent_traversal, is_within};
use std::path::Path;

let root = Path::new("reports");
assert!(is_within(Path::new("reports/june.csv"), root));
assert!(!is_within(Path::new("reports-old/june.csv"), root));
assert!(contains_parent_traversal(Path::new("reports/../private")));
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

These comparisons do not open files or follow links.
Use [cageforge-policy](https://crates.io/crates/cageforge-policy) for access rules.
The native backend checks the actual filesystem.
See the [path rules](https://github.com/m62624/cageforge/blob/main/specs/0005-shared-path-and-network-target-semantics.md).
