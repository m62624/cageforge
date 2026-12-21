// SPDX-License-Identifier: Apache-2.0

//! Native expansion of validated deny-globs into concrete mount targets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroUsize;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use cageforge_policy::PathPattern;
use cageforge_policy_compose::GlobScan;

use crate::error::LinuxBackendError;

const MAX_GLOB_MATCHES: usize = 8_192;
const MAX_GLOB_SCAN_ENTRIES: usize = 100_000;

#[derive(Default)]
struct Scanner<'a> {
    budgets: BTreeMap<usize, Budget<'a>>,
    matches: BTreeMap<PathBuf, bool>,
    ids: Vec<usize>,
}

struct Budget<'a> {
    pattern: &'a PathPattern,
    entries: usize,
    paths: BTreeSet<PathBuf>,
}

enum Visit {
    Enter(PathBuf, usize, DirectoryIdentity),
    Leave(DirectoryIdentity),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

impl<'a> Scanner<'a> {
    fn collect(
        &mut self,
        scan: &GlobScan<'a>,
        maximum: Option<usize>,
    ) -> Result<(), LinuxBackendError> {
        let root = &scan.root;
        let pattern = scan.patterns[0].1;
        if !root.is_absolute() || root == Path::new("/") {
            return Err(LinuxBackendError::UnsafeGlobScan {
                pattern: pattern.as_str().to_owned(),
                search_root: root.clone(),
            });
        }
        let Some(metadata) = follow(pattern, root)? else {
            return Ok(());
        };
        let mut limit = MAX_GLOB_SCAN_ENTRIES;
        let mut limiting = pattern;
        for &(id, rule) in &scan.patterns {
            let budget = self.budgets.entry(id).or_insert_with(|| Budget {
                pattern: rule,
                entries: 0,
                paths: BTreeSet::new(),
            });
            let remaining = MAX_GLOB_SCAN_ENTRIES - budget.entries;
            if remaining < limit {
                limit = remaining;
                limiting = rule;
            }
        }
        self.check(scan, root)?;
        if !metadata.is_dir() {
            return Ok(());
        }
        let mut stack = vec![Visit::Enter(
            root.clone(),
            0,
            DirectoryIdentity::new(&metadata),
        )];
        let mut ancestors = BTreeSet::new();
        let mut count = 0;
        while let Some(visit) = stack.pop() {
            let (path, depth, identity) = match visit {
                Visit::Leave(identity) => {
                    ancestors.remove(&identity);
                    continue;
                }
                Visit::Enter(path, depth, identity) => (path, depth, identity),
            };
            if maximum.is_some_and(|max| depth >= max) || !ancestors.insert(identity) {
                continue;
            }
            stack.push(Visit::Leave(identity));
            // Drain this directory before opening the next one. An ancestor
            // stays active until all its descendants have been processed.
            let entries = fs::read_dir(&path).map_err(|error| failure(pattern, &path, error))?;
            for entry in entries {
                count += 1;
                if count > limit {
                    return Err(LinuxBackendError::GlobScanEntryLimitExceeded {
                        pattern: limiting.as_str().to_owned(),
                        limit: MAX_GLOB_SCAN_ENTRIES,
                    });
                }
                let entry = entry.map_err(|error| failure(pattern, &path, error))?;
                let child = entry.path();
                let kind = entry
                    .file_type()
                    .map_err(|error| failure(pattern, &child, error))?;
                self.check(scan, &child)?;
                let metadata = if kind.is_symlink() {
                    follow(pattern, &child)?
                } else if kind.is_dir() {
                    Some(
                        entry
                            .metadata()
                            .map_err(|error| failure(pattern, &child, error))?,
                    )
                } else {
                    None
                };
                if let Some(directory) = metadata.filter(fs::Metadata::is_dir) {
                    stack.push(Visit::Enter(
                        child,
                        depth + 1,
                        DirectoryIdentity::new(&directory),
                    ));
                }
            }
        }
        for &(id, _) in &scan.patterns {
            if let Some(budget) = self.budgets.get_mut(&id) {
                budget.entries += count;
            }
        }
        Ok(())
    }

    fn check(&mut self, scan: &GlobScan<'_>, path: &Path) -> Result<(), LinuxBackendError> {
        scan.matching_indices(path, &mut self.ids);
        let Some(first) = self.ids.first() else {
            return Ok(());
        };
        let canonical = fs::canonicalize(path)
            .map_err(|error| failure(self.budgets[first].pattern, path, error))?;
        for id in &self.ids {
            if let Some(budget) = self.budgets.get_mut(id) {
                budget.paths.insert(path.to_path_buf());
                if canonical != path {
                    budget.paths.insert(canonical.clone());
                }
                if budget.paths.len() > MAX_GLOB_MATCHES {
                    return Err(LinuxBackendError::GlobMatchLimitExceeded {
                        pattern: budget.pattern.as_str().to_owned(),
                        limit: MAX_GLOB_MATCHES,
                    });
                }
            }
        }
        self.matches.insert(path.to_path_buf(), true);
        self.matches.entry(canonical).or_insert(false);
        Ok(())
    }
}

impl DirectoryIdentity {
    fn new(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

pub(super) fn expand(
    scans: &[GlobScan<'_>],
    max_depth: Option<NonZeroUsize>,
) -> Result<BTreeMap<PathBuf, bool>, LinuxBackendError> {
    let mut scanner = Scanner::default();
    for scan in scans {
        scanner.collect(scan, max_depth.map(NonZeroUsize::get))?;
    }
    Ok(scanner.matches)
}

fn follow(pattern: &PathPattern, path: &Path) -> Result<Option<fs::Metadata>, LinuxBackendError> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failure(pattern, path, error)),
    }
}

fn failure(pattern: &PathPattern, path: &Path, source: std::io::Error) -> LinuxBackendError {
    LinuxBackendError::GlobScanFailed {
        pattern: pattern.as_str().to_owned(),
        path: path.to_owned(),
        source,
    }
}
