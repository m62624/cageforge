// SPDX-License-Identifier: Apache-2.0

//! Compile ACLs per boundary and preserve deepest-first mutation order.
//! A discovered path carries a rule index until a fresh handle determines
//! which of the two compiled ACE lists (file or directory) applies.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::rc::Rc;

use cageforge_path::{NativePathKey, paths_equal};

use super::{
    AclAccessMode, AclEntry, AclOperation, AclOperationPath, AclPlanBuilder, CompiledAcl,
    FilesystemAclError, FilesystemAuthorities, LocalSid, PendingAclOperation, PreparedAclEntry,
    PreparedAclOperation, PreparedAclPlan, SecurityDescriptor, TreeCache,
    entries_for_existing_path, nested_acl_boundaries, open_discovered_acl_path, readers,
    visit_subtree,
};
use crate::capability::state_runtime::CapabilityStateTransitionError;
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::{PathBuffers, ValidatedPath};
use crate::filesystem::plan::{FilesystemPlan, FilesystemPlanAccess};

#[derive(Default)]
struct Descendants {
    paths: Vec<(NativePathKey, (PathBuf, usize))>,
    settled: usize,
    incomplete: bool,
    rules: Vec<Vec<AclEntry>>,
    merged: BTreeMap<(usize, usize), usize>,
}

impl Descendants {
    fn scan(
        &mut self,
        root: &PendingAclOperation,
        excluded: &[PathBuf],
    ) -> Result<(), FilesystemAclError> {
        let id = self.rules.len();
        self.rules.push(root.entries.values().cloned().collect());
        self.incomplete |= !visit_subtree(&root.path, excluded, |key, path| {
            self.paths.push((key, (path, id)));
        })?;
        // Discard overlapping names before another large scan. Waiting for
        // geometric growth keeps disjoint small roots from sorting the full
        // list once per root.
        if self.paths.len() - self.settled >= self.settled {
            self.coalesce();
        }
        Ok(())
    }

    fn coalesce(&mut self) {
        if self.paths.len() == self.settled {
            return;
        }
        // Equal keys must keep the first spelling and combine trustees in
        // discovery order. dedup_by passes the later entry first.
        self.paths.sort_by(|a, b| a.0.cmp(&b.0));
        self.paths
            .dedup_by(|(key, (_, id)), (prior, (_, previous))| {
                if key != prior {
                    return false;
                }
                self.incomplete = true;
                if previous != id {
                    *previous = *self.merged.entry((*previous, *id)).or_insert_with(|| {
                        let mut combined = PendingAclOperation::new(PathBuf::new());
                        for index in [*previous, *id] {
                            combined.merge(self.rules[index].clone(), true, Vec::new(), Vec::new());
                        }
                        self.rules.push(combined.entries.into_values().collect());
                        self.rules.len() - 1
                    });
                }
                true
            });
        self.settled = self.paths.len();
    }
}

impl PreparedAclPlan {
    pub(super) fn build(
        filesystem: &FilesystemPlan,
        materialized_directories: &[PathBuf],
        authorities: &FilesystemAuthorities,
        group_sid: &str,
        state: &CapabilityStateSession<'_>,
        cache: Option<&TreeCache>,
    ) -> Result<Self, FilesystemAclError> {
        let mut builder = AclPlanBuilder::new(filesystem, authorities, group_sid);
        builder.collect()?;
        builder.collect_materialized_foundations(materialized_directories)?;
        let mut sids = BTreeMap::new();
        let mut buffers = PathBuffers::default();
        let mut roots = Vec::new();
        for root in builder.foundation.values().chain(builder.denies.values()) {
            let entries = root.entries.values().cloned().collect::<Vec<_>>();
            let rules = Rc::new(CompiledAcl::new(
                &entries,
                &root.remove_sids,
                root.protect_dacl,
                &mut sids,
            )?);
            let path = ValidatedPath::open_acl_buffered(&root.path, &mut buffers)?;
            let prepared = rules.bind(path, true)?;
            let reuse = prepared.is_current_managed_acl(state)?;
            let key = NativePathKey::new(prepared.path.final_path());
            roots.push((
                key,
                AclOperation {
                    path: AclOperationPath::Pinned(prepared.path),
                    rules,
                    reuse,
                },
            ));
        }

        // Only a single current, read-only directory can omit discovery.
        // Every boundary and the current root DACL still run on every launch.
        let single_read = cache.is_some()
            && filesystem.missing_targets().is_empty()
            && builder.denies.is_empty()
            && roots.len() == 1
            && filesystem.targets().iter().all(|t| {
                matches!(
                    t.access(),
                    FilesystemPlanAccess::ReadRoot | FilesystemPlanAccess::PlatformReadRoot
                )
            });
        let observation = if single_read
            && let Some(cache) = cache
            && roots[0].1.reuse
            && let AclOperationPath::Pinned(path) = &roots[0].1.path
        {
            cache.check(path, filesystem, state)
        } else {
            None
        };
        let readers = readers::ReaderBudget::new();
        if let Some((watch, true)) = observation {
            return Ok(Self {
                large_read_root: false,
                watch: Some(watch),
                operations: roots.into_iter().map(|(_, op)| op).collect(),
                readers,
            });
        }
        let mut discovered = Descendants::default();
        for root in builder.foundation.values() {
            let excluded = nested_acl_boundaries(&root.path, &builder.foundation, &builder.denies);
            discovered.scan(root, &excluded)?;
        }
        for (key, root) in &builder.denies {
            let mut excluded = root.excluded_roots.values().cloned().collect::<Vec<_>>();
            // An inner restriction owns its own protected DACL. Never copy
            // an outer read grant into it or its descendants.
            if root
                .entries
                .values()
                .any(|entry| entry.mode == AclAccessMode::Allow)
            {
                excluded.extend(
                    key.subtree_in(&builder.denies)
                        .filter(|inner| !paths_equal(&inner.path, &root.path))
                        .map(|inner| inner.path.clone()),
                );
            }
            discovered.scan(root, &excluded)?;
        }
        discovered.coalesce();
        // A checkpoint changes our own journal and directory notifications.
        // An incomplete scan cannot authorize reuse, even on a quiet volume.
        let observation = observation.filter(|_| !discovered.incomplete);
        let large_read_root = single_read
            && !discovered.incomplete
            && discovered.paths.len() >= 4096
            && matches!(&roots[0].1.path, AclOperationPath::Pinned(root) if root.is_fixed_directory());
        let rules = discovered
            .rules
            .into_iter()
            .map(|entries| {
                CompiledAcl::new(&entries, &BTreeSet::new(), true, &mut sids).map(Rc::new)
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Merge the two ordered runs. For equal keys pinned operations precede
        // continuations, with foundation before deny as in the original plan.
        roots.sort_by(|a, b| a.0.cmp(&b.0));
        let mut roots = roots.into_iter().peekable();
        let mut levels = BTreeMap::<_, Vec<_>>::new();
        let mut emit = |key: NativePathKey, operation| {
            levels
                .entry(Reverse(key.depth()))
                .or_default()
                .push(operation);
        };
        for (key, (path, id)) in discovered.paths {
            while let Some((root, operation)) = roots.next_if(|(root, _)| root <= &key) {
                emit(root, operation);
            }
            emit(
                key,
                AclOperation {
                    path: AclOperationPath::Discovered(path),
                    rules: Rc::clone(&rules[id]),
                    reuse: false,
                },
            );
        }
        for (key, operation) in roots {
            emit(key, operation);
        }
        Ok(Self {
            large_read_root,
            watch: observation.map(|(watch, _)| watch),
            operations: levels.into_values().flatten().collect(),
            readers,
        })
    }
}

impl AclOperation {
    pub(super) fn prepare(
        self,
        buffers: &mut PathBuffers,
    ) -> Result<Option<PreparedAclOperation>, FilesystemAclError> {
        let (path, pinned) = match self.path {
            AclOperationPath::Pinned(path) => {
                let current = ValidatedPath::open_acl_buffered(path.final_path(), buffers)?;
                if path.identity() != current.identity() {
                    return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
                        path: path.final_path().to_owned(),
                    }
                    .into());
                }
                (current, true)
            }
            AclOperationPath::Discovered(path) => match open_discovered_acl_path(&path, buffers)? {
                Some(path) => (path, false),
                None => return Ok(None),
            },
        };
        self.rules.bind(path, pinned).map(Some)
    }
}

impl CompiledAcl {
    pub(super) fn new(
        entries: &[AclEntry],
        remove: &BTreeSet<String>,
        protect_dacl: bool,
        sids: &mut BTreeMap<String, Rc<LocalSid>>,
    ) -> Result<Self, FilesystemAclError> {
        let mut compile = |directory| {
            entries_for_existing_path(entries, directory)
                .into_iter()
                .map(|declaration| {
                    let sid = if let Some(sid) = sids.get(&declaration.sid) {
                        Rc::clone(sid)
                    } else {
                        let sid = Rc::new(LocalSid::parse("ACL entry", &declaration.sid)?);
                        sids.insert(declaration.sid.clone(), Rc::clone(&sid));
                        sid
                    };
                    Ok(PreparedAclEntry { declaration, sid })
                })
                .collect::<Result<Rc<[_]>, FilesystemAclError>>()
        };
        Ok(Self {
            directory: compile(true)?,
            file: compile(false)?,
            remove_sids: remove
                .iter()
                .map(|sid| LocalSid::parse("protected-DACL removal", sid))
                .collect::<Result<Rc<[_]>, _>>()?,
            protect_dacl,
        })
    }

    pub(super) fn bind(
        &self,
        path: ValidatedPath,
        pinned: bool,
    ) -> Result<PreparedAclOperation, FilesystemAclError> {
        let original = SecurityDescriptor::read(&path)?;
        let entries = Rc::clone(if path.is_directory() {
            &self.directory
        } else {
            &self.file
        });
        Ok(PreparedAclOperation {
            path,
            retain_path: pinned,
            inherited_continuation: !pinned,
            entries,
            remove_sids: Rc::clone(&self.remove_sids),
            protect_dacl: self.protect_dacl,
            original,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_scans_share_the_combination_and_keep_all_trustees() {
        let mut records = Descendants::default();
        records.rules.push(vec![AclEntry::deny("S-1-5-21-1", 1)]);
        records.rules.push(vec![
            AclEntry::deny("S-1-5-21-1", 2),
            AclEntry::allow("S-1-5-21-2", 4),
        ]);
        for i in 0..100 {
            let path = PathBuf::from(format!(r"C:\root\{i}"));
            for id in 0..2 {
                records
                    .paths
                    .push((NativePathKey::new(&path), (path.clone(), id)));
            }
        }
        records.coalesce();
        assert!(records.incomplete);
        assert_eq!(records.rules.len(), 3);
        assert_eq!(records.paths.len(), 100);
        for (_, (_, id)) in &records.paths {
            assert_eq!(*id, 2);
            assert_eq!(records.rules[*id].len(), 2);
            assert_eq!(records.rules[*id][0].mask, 3);
            assert_eq!(records.rules[*id][1].mask, 4);
        }
    }

    #[test]
    fn coalescing_preserves_first_spelling_and_all_rules_across_scans() {
        let mut records = Descendants::default();
        for mask in [1, 2, 4] {
            records.rules.push(vec![AclEntry::deny("S-1-5-21-1", mask)]);
        }
        let first = PathBuf::from(r"\\?\C:\root\Zulu");
        for (path, id) in [
            (first.clone(), 0),
            (PathBuf::from(r"C:\root\Alpha"), 0),
            (PathBuf::from(r"c:\ROOT\ZULU"), 1),
            (PathBuf::from(r"C:\root\zulu"), 2),
        ] {
            records.paths.push((NativePathKey::new(&path), (path, id)));
            if id == 1 {
                records.coalesce();
            }
        }
        records.coalesce();
        records.coalesce();
        assert_eq!(records.paths.len(), 2);
        assert!(records.paths[0].0 < records.paths[1].0);
        let (_, (path, id)) = &records.paths[1];
        assert_eq!(path.as_os_str(), first.as_os_str());
        assert_eq!(records.rules[*id][0].mask, 7);
    }
}
