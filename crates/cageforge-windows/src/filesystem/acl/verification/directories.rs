// SPDX-License-Identifier: Apache-2.0

//! Schedule independent managed directories within one locked, read-only
//! verification window. No worker can modify a descriptor or the journal.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    AclOperation, AclOperationPath, Batch, FilesystemAclError, MAX_BATCH, MIN_BATCH, ParentRole,
    pin_managed_directory, sibling_count, verify_children, watch,
};
use crate::capability::state::ManagedAclObject;
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::acl::readers::{DirectoryBudget, FILES_PER_READER, Sample};
use crate::filesystem::path::ValidatedPath;

// Bound open directory handles independently of the number of files.
const MAX_DIRECTORIES: usize = 32;

struct Group<'a> {
    parent: ValidatedPath,
    ancestor: &'a ManagedAclObject,
    files: Vec<&'a Path>,
}

pub(super) fn verify(
    operations: &[AclOperation],
    first: usize,
    state: &CapabilityStateSession<'_>,
    roots: &BTreeMap<OsString, usize>,
    budget: &mut DirectoryBudget,
    watch: &watch::Watch,
) -> Result<Option<Batch>, FilesystemAclError> {
    let rules = &operations[0].rules;
    if !rules.protect_dacl || !rules.remove_sids.is_empty() || operations.len() - first < MIN_BATCH
    {
        return Ok(None);
    }
    let mut groups: Vec<Group<'_>> = Vec::new();
    let mut limit = 0;
    while limit < operations.len() && groups.len() < MAX_DIRECTORIES {
        let pending = &operations[limit..];
        let n = if limit == 0 {
            first
        } else {
            sibling_count(pending, MAX_BATCH)
        };
        if n < MIN_BATCH
            || n > MAX_BATCH - limit
            || !Rc::ptr_eq(rules, &pending[0].rules)
            || pending[0].reuse
        {
            break;
        }
        // A later group may require a repair. Return to normal plan order
        // before acting on any failure to bind a speculative directory.
        let Some(group) = prepare(&pending[..n], state, roots) else {
            break;
        };
        if groups
            .iter()
            .any(|g| g.parent.identity() == group.parent.identity())
        {
            break;
        }
        groups.push(group);
        limit += n;
        if budget.calibrating() && limit >= 4 * FILES_PER_READER {
            break;
        }
    }
    if groups.is_empty() {
        return Ok(None);
    }
    let declarations = rules
        .directory
        .iter()
        .map(|e| e.declaration.clone())
        .collect::<Vec<_>>();
    // Small groups still benefit from sharing the directory validation.
    // Exclude them from timing because Windows reports CPU time in ticks.
    let sample = (limit >= 2 * FILES_PER_READER)
        .then(Sample::start)
        .flatten();
    let readers = if sample.is_some() {
        budget.select(limit, groups.len())
    } else {
        1
    };
    let verify = |index: usize| {
        let group = &groups[index];
        verify_children(
            &group.files,
            &declarations,
            state,
            &group.parent,
            ParentRole::NameOnly {
                root: &group.parent,
            },
            group.ancestor,
            Some(watch),
        )
    };
    let Some(results) = dispatch(groups.len(), readers, verify) else {
        return Ok(None);
    };
    let mut batch = Batch {
        limit,
        verified: 0,
        records: Vec::new(),
    };
    for (group, result) in groups.iter().zip(results) {
        let (n, mut records) = result?;
        batch.verified += n;
        batch.records.append(&mut records);
        if n != group.files.len() {
            break;
        }
    }
    if batch.verified == limit && limit >= 2 * FILES_PER_READER {
        budget.completed(sample, limit);
    } else if readers > 1 {
        // Repairs invalidate the cost comparison. Discard prior credit.
        *budget = DirectoryBudget::default();
    }
    Ok(Some(batch))
}

fn prepare<'a>(
    operations: &'a [AclOperation],
    state: &'a CapabilityStateSession<'_>,
    roots: &BTreeMap<OsString, usize>,
) -> Option<Group<'a>> {
    // sibling_count already checked the shared rules and exact spelling.
    let files = operations
        .iter()
        .map(|op| match &op.path {
            AclOperationPath::Discovered(file) => Some(file.as_path()),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let directory = files[0].parent()?;
    if roots.contains_key(directory.as_os_str()) {
        return None;
    }
    let ancestor = state.managed_ancestor(files[0])?;
    if directory.as_os_str() != ancestor.path().as_os_str() {
        return None;
    }
    let parent = pin_managed_directory(directory, &operations[0].rules, state).ok()??;
    Some(Group {
        parent,
        ancestor,
        files,
    })
}

// Assignment is the only shared write. Join before consuming the ordered
// prefix, including when a worker cannot start and the caller retries.
fn dispatch<T: Send>(
    count: usize,
    readers: usize,
    check: impl Fn(usize) -> T + Sync,
) -> Option<Vec<T>> {
    if readers == 1 {
        return Some((0..count).map(check).collect());
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut results = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= count {
                break;
            }
            results.push((index, check(index)));
        }
        results
    };
    std::thread::scope(|scope| {
        let mut tasks = Vec::with_capacity(readers - 1);
        for _ in 1..readers {
            tasks.push(std::thread::Builder::new().spawn_scoped(scope, work).ok()?);
        }
        let mut results = work();
        for task in tasks {
            results.extend(
                task.join()
                    .unwrap_or_else(|error| std::panic::resume_unwind(error)),
            );
        }
        results.sort_unstable_by_key(|(index, _)| *index);
        Some(results.into_iter().map(|(_, result)| result).collect())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workers_claim_each_group_once_and_restore_plan_order() {
        for readers in 1..=4 {
            let calls = [const { AtomicUsize::new(0) }; MAX_DIRECTORIES];
            let results = dispatch(calls.len(), readers, |i| {
                calls[i].fetch_add(1, Ordering::Relaxed);
                if i % 2 == 0 {
                    std::thread::yield_now();
                }
                i
            })
            .unwrap();
            assert!(results.into_iter().eq(0..calls.len()));
            assert!(calls.iter().all(|n| n.load(Ordering::Relaxed) == 1));
        }
    }
}
