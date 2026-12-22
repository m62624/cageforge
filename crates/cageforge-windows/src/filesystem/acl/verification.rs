// SPDX-License-Identifier: Apache-2.0

//! Validate a contiguous prefix between mutations. Stop at the first
//! unverified file in plan order, discarding speculative later results.
//! A retry must use new handles and the current transaction state.

use super::*;

const MIN_BATCH: usize = 512;
const MAX_READERS: usize = 4;

type VerifiedPrefix = (usize, Vec<AppliedAclOperation>);

impl PreparedAclPlan {
    pub(super) fn verify_unchanged_prefix(
        operations: &[AclOperation],
        state: &CapabilityStateSession<'_>,
    ) -> Result<Option<VerifiedPrefix>, FilesystemAclError> {
        if operations.len() < MIN_BATCH {
            return Ok(None);
        }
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
        if path.parent().map(Path::as_os_str) != Some(ancestor.path().as_os_str()) {
            return Ok(None);
        }
        let Some(parent) = operations.iter().find_map(|op| match &op.path {
            AclOperationPath::Pinned(root)
                if op.reuse && root.final_path().as_os_str() == ancestor.path().as_os_str() =>
            {
                Some(root)
            }
            _ => None,
        }) else {
            return Ok(None);
        };
        if !parent.is_fixed_directory() {
            return Ok(None);
        }
        let paths = operations
            .iter()
            .map_while(|op| match &op.path {
                AclOperationPath::Discovered(path)
                    if Rc::ptr_eq(rules, &op.rules)
                        && !op.reuse
                        && path.parent().map(Path::as_os_str)
                            == Some(parent.final_path().as_os_str()) =>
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
        let parallelism = std::thread::available_parallelism().map_or(1, usize::from);
        let readers = reader_count(paths.len(), parallelism);
        let verify = |slice: &[&Path]| verify_children(slice, &declarations, state, parent);
        if readers == 1 {
            return verify(&paths).map(Some);
        }
        std::thread::scope(|scope| {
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
        })
    }
}

fn reader_count(paths: usize, parallelism: usize) -> usize {
    (paths / MIN_BATCH)
        .min(parallelism / 2)
        .clamp(1, MAX_READERS)
}

fn verify_children(
    paths: &[&Path],
    entries: &[AclEntry],
    state: &CapabilityStateSession<'_>,
    parent: &ValidatedPath,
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
    let mut buffers = PathBuffers::default();
    buffers.nt_base = parent.batch_name();
    let mut verified = 0;
    let mut records = Vec::new();
    let rules = CompiledAcl::new(entries, &BTreeSet::new(), true, &mut BTreeMap::new())?;
    for path in paths {
        let child = match parent.open_acl_child(path, &mut buffers) {
            Ok(child) if !child.is_directory() => child,
            Ok(_) => break,
            Err(error) if error.is_not_found() => break,
            Err(error) => return Err(error.into()),
        };
        let op = rules.bind(child, false)?;
        let original = op.original.snapshot(&op.path)?;
        let identity = persisted_identity(&op.path);
        if !op.is_current_managed_acl_snapshot(state, &identity, &original)?
            && !op.inherits_verified_managed_boundary(state, &original, Some(parent))?
        {
            break;
        }
        // An ancestor change during rollback can affect inherited permissions.
        if !original.is_protected() {
            records.push(AppliedAclOperation {
                path: op.path.final_path().to_owned(),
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
    Ok((verified, records))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_bounded_by_work_and_available_cpus() {
        assert_eq!(reader_count(MIN_BATCH, 16), 1);
        assert_eq!(reader_count(2 * MIN_BATCH, 16), 2);
        assert_eq!(reader_count(100_000, 1), 1);
        assert_eq!(reader_count(100_000, 4), 2);
        assert_eq!(reader_count(100_000, 128), MAX_READERS);
    }
}
