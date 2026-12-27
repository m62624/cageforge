// SPDX-License-Identifier: Apache-2.0

//! Share a durable intent only for fresh, identical, independent file changes.
//! All pins live until verified completion. Other work uses the serial protocol.

use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use super::leaf_recovery::matches_leaf;
use super::{
    AclOperation, AclOperationPath, AppliedAclOperation, FilesystemAclError, PreparedAclOperation,
    SecurityDescriptor, apply_persisted_dacl, canonical_acl, filter_acl, persisted_identity, watch,
};
use crate::capability::state::journal::{LEAF_BATCH_LIMIT, LeafBatch};
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::{PathBuffers, ValidatedPath};

#[derive(Default)]
pub(super) struct Writer {
    after: Option<usize>,
    buffers: PathBuffers,
}

impl Writer {
    pub(super) fn ready(&self, entries: &[AclOperation]) -> bool {
        entries.len() >= 2 && self.after.is_none_or(|left| entries.len() <= left)
    }

    pub(super) fn apply(
        &mut self,
        entries: &[AclOperation],
        state: &mut CapabilityStateSession<'_>,
        applied: &mut Vec<AppliedAclOperation>,
        mut watch: Option<&mut watch::Watch>,
    ) -> Result<usize, FilesystemAclError> {
        let head = &entries[0];
        let AclOperationPath::Discovered(first) = &head.path else {
            return Ok(0);
        };
        if head.reuse || !head.rules.protect_dacl || !head.rules.remove_sids.is_empty() {
            return Ok(0);
        }
        let Some(directory) = first.parent() else {
            return Ok(0);
        };
        let width = entries
            .iter()
            .take(LEAF_BATCH_LIMIT)
            .take_while(|op| {
                !op.reuse
                    && Rc::ptr_eq(&head.rules, &op.rules)
                    && matches!(&op.path, AclOperationPath::Discovered(path)
                    if path.parent().map(Path::as_os_str) == Some(directory.as_os_str()))
            })
            .count();
        // A serial fallback must not disable batching in the next directory.
        self.after = Some(entries.len() - width);
        if width < 2 || state.managed_ancestor(first).is_some() {
            return Ok(0);
        }
        let Ok(parent) = ValidatedPath::pin_batch_member(directory) else {
            return Ok(0);
        };
        if !parent.is_fixed_directory()
            || parent.final_path().as_os_str() != directory.as_os_str()
            || !parent.is_current_directory()?
        {
            return Ok(0);
        }
        self.buffers.nt_base = parent.batch_name();
        let mut group = Vec::with_capacity(width);
        let mut members = Vec::with_capacity(width);
        let mut original = None;
        for op in &entries[..width] {
            let AclOperationPath::Discovered(path) = &op.path else {
                break;
            };
            let Ok(leaf) = parent.pin_batch_child(path, &mut self.buffers) else {
                break;
            };
            let id = persisted_identity(&leaf);
            if !matches_leaf(&leaf, path, &id)
                || leaf.identity().volume_serial_number()
                    != parent.identity().volume_serial_number()
            {
                break;
            }
            let item = op.rules.bind(leaf, false)?;
            let before = item.original.snapshot(&item.path)?;
            if original
                .as_ref()
                .is_some_and(|snapshot| snapshot != &before)
                || state.checked_acl_object(path, &id, &before)?.is_some()
            {
                break;
            }
            original.get_or_insert(before);
            members.push((path.clone(), id));
            group.push(item);
        }
        let Some(before) = original.filter(|_| group.len() >= 2) else {
            return Ok(0);
        };
        if self.buffers.nt_base.is_some() && parent.batch_name() != self.buffers.nt_base {
            return Ok(0);
        }
        let first = &group[0];
        let filtered = filter_acl(&first.path, first.original.dacl, &[])?;
        let target = canonical_acl(&first.path, filtered.as_ptr(), &first.entries)?;
        let after = target.snapshot(true)?;
        if before == after {
            return Ok(0);
        }
        let shared = Arc::new(before.clone());
        let batch = LeafBatch {
            members,
            before,
            after,
        };
        let (count, failure) = state.apply_leaf_batch(batch, |intent, progress| {
            for (item, (path, id)) in group.iter().zip(&intent.members) {
                let leaf = &item.path;
                if !leaf.is_current_leaf(&mut self.buffers)?
                    || !matches_leaf(leaf, path, id)
                    || SecurityDescriptor::read(leaf)?.snapshot(leaf)? != intent.before
                {
                    return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                        path: path.clone(),
                    });
                }
                progress.write(|| {
                    apply_persisted_dacl(leaf, &intent.after)?;
                    item.verify_root(&intent.after)?;
                    if !matches_leaf(leaf, path, id) {
                        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                            path: path.clone(),
                        });
                    }
                    Ok(())
                })?;
                if let Some(observer) = watch.as_mut() {
                    observer.observe_file(leaf);
                }
            }
            Ok(())
        })?;
        applied.extend(group.iter().take(count).map(|item: &PreparedAclOperation| {
            AppliedAclOperation {
                path: item.path.final_path().to_owned(),
                identity: persisted_identity(&item.path),
                original: Arc::clone(&shared),
            }
        }));
        if let Some(error) = failure {
            return Err(error);
        }
        self.after = None;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::{AclOperation, AclOperationPath, LEAF_BATCH_LIMIT, Rc, Writer};
    use crate::capability::store::test_store;
    use crate::filesystem::acl::CompiledAcl;

    #[test]
    fn one_file_does_not_suppress_the_next_directory() {
        let (_dir, store) = test_store();
        let mut state = store.begin().unwrap();
        let rules = Rc::new(CompiledAcl {
            directory: Rc::from([]),
            file: Rc::from([]),
            remove_sids: Rc::from([]),
            protect_dacl: true,
        });
        let operations = (0..=LEAF_BATCH_LIMIT)
            .map(|index| AclOperation {
                path: AclOperationPath::Discovered(if index == 0 {
                    r"C:\a\only".into()
                } else {
                    format!(r"C:\b\file{index}").into()
                }),
                rules: Rc::clone(&rules),
                reuse: false,
            })
            .collect::<Vec<_>>();
        let mut writer = Writer::default();
        assert!(writer.ready(&operations));
        let count = writer
            .apply(&operations, &mut state, &mut Vec::new(), None)
            .unwrap();
        assert_eq!(count, 0);
        assert!(writer.ready(&operations[1..]));
    }
}
