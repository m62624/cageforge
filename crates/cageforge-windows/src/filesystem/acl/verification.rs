// SPDX-License-Identifier: Apache-2.0

//! Validate a contiguous prefix between mutations. Stop at the first
//! unverified file in plan order, discarding speculative later results.
//! A retry must use new handles and the current transaction state.

mod directories;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use super::readers::{FILES_PER_READER, ReaderBudget};
use super::{
    AclEntry, AclOperation, AclOperationPath, AppliedAclOperation, CompiledAcl, FilesystemAclError,
    persisted_identity, readers, watch,
};
use crate::capability::state::{ManagedAclObject, PersistedDacl};
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::{PathBuffers, ValidatedPath};

// Amortize directory binding across siblings, including short groups in
// wide trees. The separate reader budget keeps small batches single-threaded.
const MIN_BATCH: usize = 8;
const MAX_BATCH: usize = 16_384;

pub(super) struct Batch {
    pub(super) limit: usize,
    pub(super) verified: usize,
    pub(super) records: Vec<AppliedAclOperation>,
}

pub(super) struct Schedule {
    directories: readers::DirectoryBudget,
    // Distance from the end remains stable as the iterator consumes entries.
    parents: BTreeMap<OsString, usize>,
    // Entries after the current group, counted from the end of the plan.
    after: usize,
    window: usize,
}

enum ParentRole<'a> {
    Managed,
    NameOnly { root: &'a ValidatedPath },
}

pub(super) enum AncestorLookup<'a> {
    Standard,
    Direct(&'a ValidatedPath),
    Nested {
        root: &'a ValidatedPath,
        buffers: PathBuffers,
    },
}

type VerifiedPrefix = (usize, Vec<AppliedAclOperation>);

impl Schedule {
    pub(super) fn new(operations: &[AclOperation]) -> Self {
        let mut parents = BTreeMap::new();
        if operations.len() >= MIN_BATCH {
            for (index, op) in operations.iter().enumerate() {
                if op.reuse
                    && let AclOperationPath::Pinned(root) = &op.path
                {
                    parents
                        .entry(root.final_path().as_os_str().to_owned())
                        .or_insert(operations.len() - index);
                }
            }
        }
        Self {
            directories: Default::default(),
            parents,
            after: operations.len(),
            window: MAX_BATCH,
        }
    }

    pub(super) fn next_limit(&mut self, operations: &[AclOperation]) -> Option<usize> {
        if operations.len() < MIN_BATCH || self.parents.is_empty() || operations.len() > self.after
        {
            return None;
        }
        let len = sibling_count(operations, self.window);
        self.after = operations.len() - len;
        (len >= MIN_BATCH).then_some(len)
    }

    // After a repair, retry with one reader. If that small window also
    // stops early, finish it serially. Only successful runs grow the window.
    // A tree needing a repair on every file therefore costs linear work.
    pub(super) fn accept(&mut self, limit: usize, count: usize) {
        if count == limit {
            self.window = (self.window * 2).min(MAX_BATCH);
        } else if self.window > FILES_PER_READER {
            self.after += limit - count;
            self.window = FILES_PER_READER;
        }
    }

    pub(super) fn verify_pending(
        &mut self,
        operations: &[AclOperation],
        state: &CapabilityStateSession<'_>,
        readers: &mut ReaderBudget,
        watch: Option<&watch::Watch>,
    ) -> Result<Option<Batch>, FilesystemAclError> {
        let Some(limit) = self.next_limit(operations) else {
            return Ok(None);
        };
        if self.window == MAX_BATCH
            && limit < MAX_BATCH
            && operations.len() >= 2 * FILES_PER_READER
            && let Some(watch) = watch
            && let Some(batch) = directories::verify(
                operations,
                limit,
                state,
                &self.parents,
                &mut self.directories,
                watch,
            )?
        {
            self.after = operations.len() - batch.limit;
            return Ok(Some(batch));
        }
        Ok(self
            .verify_unchanged_prefix(operations, limit, state, readers, watch)?
            .map(|(verified, records)| Batch {
                limit,
                verified,
                records,
            }))
    }

    fn verify_unchanged_prefix(
        &self,
        operations: &[AclOperation],
        limit: usize,
        state: &CapabilityStateSession<'_>,
        budget: &mut ReaderBudget,
        watch: Option<&watch::Watch>,
    ) -> Result<Option<VerifiedPrefix>, FilesystemAclError> {
        let first = &operations[0];
        let AclOperationPath::Discovered(path) = &first.path else {
            return Ok(None);
        };
        let rules = &first.rules;
        if !rules.protect_dacl || !rules.remove_sids.is_empty() {
            return Ok(None);
        }
        let Some(ancestor) = state.managed_ancestor(path) else {
            return Ok(None);
        };
        let Some(directory) = path.parent() else {
            return Ok(None);
        };
        let planned = self
            .parents
            .get(ancestor.path().as_os_str())
            .and_then(|distance| operations.len().checked_sub(*distance))
            .and_then(|index| operations.get(index));
        let managed_directory;
        let parent = if let Some(op) = planned {
            let AclOperationPath::Pinned(parent) = &op.path else {
                return Ok(None);
            };
            if !op.reuse
                || parent.final_path().as_os_str() != ancestor.path().as_os_str()
                || !parent.is_fixed_directory()
            {
                return Ok(None);
            }
            parent
        } else {
            // Each watched tree has its own read root. A closer managed
            // directory still needs its own operation later in the plan.
            if watch.is_none() || directory.as_os_str() != ancestor.path().as_os_str() {
                return Ok(None);
            }
            let Some(pin) = pin_managed_directory(directory, rules, state)? else {
                return Ok(None);
            };
            managed_directory = pin;
            &managed_directory
        };
        // An intermediate directory can pin a spelling, never an ACL grant.
        // Only a direct managed parent can supply its handle for inheritance.
        let direct = directory.as_os_str() == parent.final_path().as_os_str();
        if !direct && !nested_group(directory, parent.final_path()) {
            return Ok(None);
        }
        let paths = operations[..limit]
            .iter()
            .map_while(|op| match &op.path {
                AclOperationPath::Discovered(path)
                    if Rc::ptr_eq(rules, &op.rules)
                        && !op.reuse
                        && path.parent().map(Path::as_os_str) == Some(directory.as_os_str()) =>
                {
                    Some(path.as_path())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if paths.len() < MIN_BATCH {
            return Ok(None);
        }
        // Parsed SIDs are local to each reader. Only immutable declarations,
        // the pinned parent handle and the locked state cross thread boundaries.
        let declarations = rules
            .directory
            .iter()
            .map(|e| e.declaration.clone())
            .collect::<Vec<_>>();
        if !direct || planned.is_none() {
            // Reopen the managed ancestor for every inherited file. Only
            // the exact spelling of the immediate directory is shared.
            let directory_pin;
            let pinned = if direct {
                parent
            } else {
                let Some(path) = pin_directory(directory)? else {
                    return Ok(None);
                };
                directory_pin = path;
                &directory_pin
            };
            return verify_children(
                &paths,
                &declarations,
                state,
                pinned,
                ParentRole::NameOnly { root: parent },
                ancestor,
                watch,
            )
            .map(Some);
        }
        let readers = budget.select(paths.len());
        let verify = |slice: &[&Path]| {
            verify_children(
                slice,
                &declarations,
                state,
                parent,
                ParentRole::Managed,
                ancestor,
                watch,
            )
        };
        if readers == 1 {
            return verify(&paths).map(Some);
        }
        let started = Instant::now();
        let result = std::thread::scope(|scope| -> Result<_, FilesystemAclError> {
            let mut tasks = Vec::with_capacity(readers);
            for slice in paths.chunks(paths.len().div_ceil(readers)) {
                let Ok(task) =
                    std::thread::Builder::new().spawn_scoped(scope, move || verify(slice))
                else {
                    // The scope joins already started readers before serial retry.
                    return Ok(None);
                };
                tasks.push((slice.len(), task));
            }
            let mut records = Vec::new();
            let mut verified = 0;
            for (len, task) in tasks {
                let (count, mut batch) = task
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
                records.append(&mut batch);
                verified += count;
                if count < len {
                    break;
                }
            }
            Ok(Some((verified, records)))
        })?;
        if let Some((MAX_BATCH, _)) = &result {
            budget.completed_window(started.elapsed());
        }
        Ok(result)
    }
}

fn pin_managed_directory(
    directory: &Path,
    rules: &CompiledAcl,
    state: &CapabilityStateSession<'_>,
) -> Result<Option<ValidatedPath>, FilesystemAclError> {
    let Some(path) = pin_directory(directory)? else {
        return Ok(None);
    };
    let bound = rules.bind(path, true)?;
    Ok(bound.is_current_managed_acl(state)?.then_some(bound.path))
}

fn pin_directory(directory: &Path) -> Result<Option<ValidatedPath>, FilesystemAclError> {
    let Ok(path) = ValidatedPath::open_for_acl(directory) else {
        return Ok(None);
    };
    Ok((path.is_fixed_directory()
        && path.final_path().as_os_str() == directory.as_os_str()
        && path.is_current_directory()?)
    .then_some(path))
}

// Every non-empty input consumes at least one position. The scan is bounded
// even when many individual repairs interrupt speculative verification.
fn sibling_count(operations: &[AclOperation], window: usize) -> usize {
    let first = &operations[0];
    let AclOperationPath::Discovered(path) = &first.path else {
        return 1;
    };
    let parent = path.parent().map(Path::as_os_str);
    let same_group = |op: &&AclOperation| {
        matches!(&op.path, AclOperationPath::Discovered(p)
            if !op.reuse && Rc::ptr_eq(&first.rules, &op.rules)
                && p.parent().map(Path::as_os_str) == parent)
    };
    1 + operations
        .iter()
        .take(window)
        .skip(1)
        .take_while(same_group)
        .count()
}

// A one-reader retry must remain eligible so a successful prefix can
// grow the next window after a repair.
fn nested_group(directory: &Path, root: &Path) -> bool {
    directory.strip_prefix(root).is_ok_and(|suffix| {
        !suffix.as_os_str().is_empty()
            && suffix
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
    })
}

fn verify_children(
    paths: &[&Path],
    entries: &[AclEntry],
    state: &CapabilityStateSession<'_>,
    parent: &ValidatedPath,
    role: ParentRole<'_>,
    ancestor: &ManagedAclObject,
    watch: Option<&watch::Watch>,
) -> Result<VerifiedPrefix, FilesystemAclError> {
    // Independent opens avoid sharing the synchronous parent file object
    // across workers. Keep the original directory pinned throughout.
    let Ok(reader) = ValidatedPath::open_for_acl(parent.final_path()) else {
        return Ok((0, Vec::new()));
    };
    if reader.identity() != parent.identity()
        || !reader.is_current_directory()?
        || reader.final_path().as_os_str() != parent.final_path().as_os_str()
    {
        return Ok((0, Vec::new()));
    }
    let parent = &reader;
    // Keep the immediate directory and managed root bindings independent.
    // A nested lookup reopens the root before every inherited ACL check.
    let mut lookup = match role {
        ParentRole::Managed => AncestorLookup::Direct(parent),
        ParentRole::NameOnly { root } => {
            let mut buffers = PathBuffers::default();
            buffers.nt_base = root.batch_name();
            if buffers.nt_base.is_some() {
                AncestorLookup::Nested { root, buffers }
            } else {
                AncestorLookup::Standard
            }
        }
    };
    let mut buffers = PathBuffers::default();
    buffers.nt_base = parent.batch_name();
    let mut verified = 0;
    let mut records = Vec::<AppliedAclOperation>::new();
    let rules = CompiledAcl::new(entries, &BTreeSet::new(), true, &mut BTreeMap::new())?;
    for path in paths {
        let child = match parent.open_acl_child(path, &mut buffers) {
            Ok(child) if !child.is_directory() => child,
            Ok(_) => break,
            Err(error) if error.is_not_found() => break,
            Err(error) => return Err(error.into()),
        };
        if let Some(watch) = watch {
            watch.observe_file(&child);
        }
        let op = rules.bind(child, false)?;
        let original = op.original.snapshot(&op.path)?;
        let identity = persisted_identity(&op.path);
        if !op.is_current_managed_acl_snapshot(state, &identity, &original)?
            && !op.inherits_verified_managed_boundary(
                state,
                &original,
                Some((parent.final_path(), ancestor)),
                &mut lookup,
            )?
        {
            break;
        }
        // An ancestor change during rollback can affect inherited permissions.
        if !original.is_protected() {
            let original = rollback_snapshot(records.last().map(|r| &r.original), original);
            records.push(AppliedAclOperation {
                path: op.path.into_final_path(),
                identity,
                original,
            });
        }
        verified += 1;
    }
    // Revalidate even a partial prefix before accepting any of its records.
    if buffers.nt_base.is_some() && parent.batch_name() != buffers.nt_base {
        return Ok((0, Vec::new()));
    }
    if let AncestorLookup::Nested { root, buffers } = lookup
        && (!root.is_current_directory()? || root.batch_name() != buffers.nt_base)
    {
        return Ok((0, Vec::new()));
    }
    Ok((verified, records))
}

// Only the storage for an already verified snapshot can be shared.
// The per-file identity, path and position in the rollback sequence are unique.
fn rollback_snapshot(
    previous: Option<&Arc<PersistedDacl>>,
    current: PersistedDacl,
) -> Arc<PersistedDacl> {
    match previous {
        Some(snapshot) if snapshot.as_ref() == &current => Arc::clone(snapshot),
        _ => Arc::new(current),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_shares_only_identical_snapshots() {
        let empty = |revision, protected| {
            PersistedDacl::new(vec![revision, 0, 8, 0, 0, 0, 0, 0], protected).unwrap()
        };
        let first = rollback_snapshot(None, empty(2, false));
        let same = rollback_snapshot(Some(&first), empty(2, false));
        assert!(Arc::ptr_eq(&first, &same));
        for other in [empty(4, false), empty(2, true)] {
            let different = rollback_snapshot(Some(&first), other.clone());
            assert!(!Arc::ptr_eq(&first, &different));
            assert_eq!(*different, other);
        }
    }

    fn siblings(paths: &[(&str, usize)]) -> Vec<AclOperation> {
        let rules = Rc::new(CompiledAcl {
            directory: Rc::from([]),
            file: Rc::from([]),
            remove_sids: Rc::from([]),
            protect_dacl: true,
        });
        paths
            .iter()
            .flat_map(|&(parent, n)| {
                let rules = &rules;
                (0..n).map(move |i| AclOperation {
                    path: AclOperationPath::Discovered(Path::new(parent).join(i.to_string())),
                    rules: Rc::clone(rules),
                    reuse: false,
                })
            })
            .collect()
    }

    // Only exercise group scheduling. A fake position cannot verify a parent.
    fn schedule(ops: &[AclOperation]) -> Schedule {
        let mut schedule = Schedule::new(ops);
        schedule.parents.insert(OsString::from("root"), 1);
        schedule
    }

    #[test]
    fn nested_groups_require_a_strict_descendant_of_the_pinned_root() {
        let root = Path::new(r"\\?\C:\project");
        let nested = root.join(r"src\lib");
        assert!(nested_group(&nested, root));
        assert!(!nested_group(root, root));
        for other in [
            r"\\?\C:\project2\src",
            r"\\?\D:\project\src",
            r"\\?\C:\project\..\other",
            r"\\?\C:\project\.\src",
        ] {
            assert!(!nested_group(Path::new(other), root));
        }
    }

    #[test]
    fn short_prefix_does_not_disable_later_siblings() {
        let ops = siblings(&[("root/nested", 1), ("root", MAX_BATCH + MIN_BATCH)]);
        let mut plan = schedule(&ops);
        assert_eq!(plan.next_limit(&ops), None);
        assert_eq!(plan.next_limit(&ops[1..]), Some(MAX_BATCH));
        plan.accept(MAX_BATCH, MAX_BATCH);
        assert_eq!(plan.next_limit(&ops[1 + MAX_BATCH..]), Some(MIN_BATCH));
    }

    #[test]
    fn changed_rules_separate_groups_and_missing_parent_stays_serial() {
        let mut ops = siblings(&[("root", MIN_BATCH - 1)]);
        ops.extend(siblings(&[("root", MIN_BATCH)]));
        assert_eq!(Schedule::new(&ops).next_limit(&ops), None);
        let mut plan = schedule(&ops);
        for i in 0..MIN_BATCH - 1 {
            assert_eq!(plan.next_limit(&ops[i..]), None);
        }
        assert_eq!(plan.next_limit(&ops[MIN_BATCH - 1..]), Some(MIN_BATCH));
    }

    #[test]
    fn repeated_repairs_bound_speculation_and_resume() {
        let ops = siblings(&[("root", 4 * FILES_PER_READER)]);
        let mut plan = schedule(&ops);
        assert_eq!(plan.next_limit(&ops), Some(ops.len()));
        plan.accept(ops.len(), 3);
        assert_eq!(plan.next_limit(&ops[4..]), Some(FILES_PER_READER));
        plan.accept(FILES_PER_READER, 0);
        for i in 5..4 + FILES_PER_READER {
            assert_eq!(plan.next_limit(&ops[i..]), None);
        }
        let tail = &ops[4 + FILES_PER_READER..];
        assert_eq!(plan.next_limit(tail), Some(FILES_PER_READER));
        plan.accept(FILES_PER_READER, FILES_PER_READER);
        assert_eq!(
            plan.next_limit(&tail[FILES_PER_READER..]),
            Some(2 * FILES_PER_READER - 4)
        );
    }
}
