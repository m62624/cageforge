// SPDX-License-Identifier: Apache-2.0

//! Lexical candidates only. A hit never establishes filesystem identity or access.

use std::collections::{BTreeMap, HashMap};

use super::{NativePathKey, native::NativeComponentKey};

/// Internal backend index for repeated lookups of validated absolute paths.
#[doc(hidden)]
pub struct NativeRootIndex<T> {
    strategy: Strategy<T>,
}

enum Strategy<T> {
    Linear(Vec<(NativePathKey, T)>),
    Sorted(Vec<(NativePathKey, T)>),
    Hashed(Vec<usize>, HashMap<Vec<NativeComponentKey>, T>),
}

impl<T> NativeRootIndex<T> {
    /// Equal keys select the last value, as in a stable maximum by depth.
    pub fn new(mut roots: Vec<(NativePathKey, T)>, queries: usize) -> Self {
        let strategy = if roots.len() <= 16 || queries <= 8 {
            Strategy::Linear(roots)
        } else {
            let mut depths = Vec::new();
            if roots.len() >= 128 && queries >= 64 {
                for (key, _) in &roots {
                    if !depths.contains(&key.depth()) {
                        depths.push(key.depth());
                        if depths.len() > 4 {
                            break;
                        }
                    }
                }
            }
            if (1..=4).contains(&depths.len()) {
                depths.sort_unstable_by(|a, b| b.cmp(a));
                Strategy::Hashed(depths, roots.into_iter().map(|(k, v)| (k.0, v)).collect())
            } else {
                roots.sort_by(|a, b| a.0.cmp(&b.0));
                Strategy::Sorted(roots)
            }
        };
        Self { strategy }
    }

    /// Returns the deepest component prefix, including an exact match.
    pub fn nearest(&self, path: &NativePathKey) -> Option<&T> {
        match &self.strategy {
            Strategy::Linear(roots) => roots
                .iter()
                .filter(|(key, _)| path.0.starts_with(&key.0))
                .max_by_key(|(key, _)| key.depth())
                .map(|(_, v)| v),
            Strategy::Sorted(roots) => {
                let mut search = roots.as_slice();
                let mut prefix = path.0.as_slice();
                loop {
                    let end = search.partition_point(|(k, _)| k.0.as_slice() <= prefix);
                    let (key, value) = search.get(end.checked_sub(1)?)?;
                    if prefix.starts_with(&key.0) {
                        return Some(value);
                    }
                    // Every intervening sibling is outside the common prefix.
                    let common = prefix
                        .iter()
                        .zip(&key.0)
                        .take_while(|(a, b)| a == b)
                        .count();
                    prefix = &prefix[..common];
                    search = &search[..end - 1];
                }
            }
            Strategy::Hashed(depths, roots) => depths
                .iter()
                .find_map(|&depth| roots.get(path.0.get(..depth)?)),
        }
    }
}

impl NativePathKey {
    /// Number of normalized components, including root and volume markers.
    #[doc(hidden)]
    pub fn depth(&self) -> usize {
        self.0.len()
    }

    /// Find the closest strict ancestor in a live map of validated absolute paths.
    #[doc(hidden)]
    pub fn ancestor_in<K: std::borrow::Borrow<Self> + Ord, T>(
        self,
        map: &BTreeMap<K, T>,
    ) -> Option<&T> {
        self.ancestor_lookup(|key| map.get(key))
    }

    /// Query strict ancestors, nearest first, with an exact native-key lookup.
    #[doc(hidden)]
    pub fn ancestor_lookup<'a, T>(
        mut self,
        mut lookup: impl FnMut(&Self) -> Option<&'a T>,
    ) -> Option<&'a T> {
        while self.0.pop().is_some() {
            if let Some(value) = lookup(&self) {
                return Some(value);
            }
        }
        None
    }

    /// Iterate descendants in an ordered index of validated absolute paths.
    #[doc(hidden)]
    pub fn subtree_in<'a, T>(&'a self, map: &'a BTreeMap<Self, T>) -> impl Iterator<Item = &'a T> {
        map.range(self..)
            .take_while(|(key, _)| key.0.starts_with(&self.0))
            .map(|(_, v)| v)
    }
}
