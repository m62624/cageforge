// SPDX-License-Identifier: Apache-2.0

//! Each operation clones an Arc under one registry lock. Never take another
//! lock, call JNI, wait or drop the last resource while holding that lock.
//! IDs are process-wide and never reused, including across handle types.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
};

use cageforge::{HostPermissionStore, PermissionGrant, PermissionRequest, PolicyCeiling};
use cageforge_bindings_core::{Grant, Request};
use jni::sys::jlong;

use super::{ChildState, RuntimeState, error::BindingError};

pub(super) struct Registry<T>(LazyLock<Mutex<HashMap<jlong, Arc<T>>>>);

static NEXT: Mutex<i64> = Mutex::new(0);
pub(super) static HELPERS: Registry<cageforge::NativeHelpers> = Registry::new();
pub(super) static RUNTIMES: Registry<RuntimeState> = Registry::new();
pub(super) static CHILDREN: Registry<ChildState> = Registry::new();
pub(super) static CEILINGS: Registry<PolicyCeiling> = Registry::new();
pub(super) static REVIEWS: Registry<Request> = Registry::new();
pub(super) static DECISIONS: Registry<Grant> = Registry::new();
pub(super) static PREFLIGHT: Registry<PermissionRequest> = Registry::new();
pub(super) static GRANTS: Registry<PermissionGrant> = Registry::new();
pub(super) static STORES: Registry<HostPermissionStore> = Registry::new();

impl<T> Registry<T> {
    const fn new() -> Self {
        Self(LazyLock::new(Mutex::default))
    }

    pub(super) fn insert(&self, value: T) -> Result<jlong, BindingError> {
        let id = {
            let mut next = NEXT.lock().unwrap_or_else(|e| e.into_inner());
            *next = next
                .checked_add(1)
                .ok_or_else(|| "native handles exhausted".to_owned())?;
            *next
        };
        let owned = Arc::new(value);
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, owned);
        Ok(id)
    }

    pub(super) fn get(&self, id: jlong) -> Option<Arc<T>> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
    }

    pub(super) fn remove(&self, id: jlong) {
        let removed = self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        drop(removed);
    }
}

#[cfg(test)]
mod tests {
    use super::Registry;

    #[test]
    fn close_invalidates_only_the_owner_and_keeps_inflight_calls_alive() {
        let handles = Registry::new();
        let other = Registry::new();
        let id = handles.insert(23).unwrap();
        let sibling = other.insert(42).unwrap();
        let active = handles.get(id).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| handles.remove(id));
        });
        handles.remove(id);
        assert!(handles.get(id).is_none());
        assert!(other.get(id).is_none());
        assert_ne!(id, handles.insert(23).unwrap());
        assert_eq!(*active, 23);
        assert_eq!(*other.get(sibling).unwrap(), 42);
    }
}
