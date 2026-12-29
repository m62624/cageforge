// SPDX-License-Identifier: Apache-2.0

//! One local waiter per setup. A Windows range lock elects the only writer
//! across processes. The last owner joins it before dropping the setup lease.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use cageforge_path::NativePathKey;
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
};

use super::lock::CapabilityLock;
use super::state::database::{self, Maintenance};
use super::store::{CapabilityStateSession, CapabilityStateStore, CapabilityStateStoreError};
use crate::filesystem::acl::FilesystemAclEnforcement;
use crate::setup::maintenance::{WindowsMaintenanceSettings, read_settings};

const DAY: u64 = 86_400;
const MIB: u64 = 1 << 20;
const RETRY: u64 = 60;
const AFTER_FOREGROUND: u64 = 1;
const WORKER: u32 = 3;
pub(super) const FOREGROUND: u32 = 4;
// Offset five belongs to the settings writer. A hash collision only defers work.
const FIRST_PROFILE: u32 = 16;
static WAITERS: Mutex<Vec<Weak<Waiter>>> = Mutex::new(Vec::new());

pub(crate) struct PolicyUse {
    profile: String,
    _pin: CapabilityLock,
    worker: Option<Arc<Waiter>>,
}

#[derive(Default)]
pub(crate) struct SessionUse {
    pins: Mutex<BTreeMap<String, Arc<PolicyUse>>>,
    worker: Option<Arc<Waiter>>,
}

struct Waiter {
    directory: NativePathKey,
    stop: Arc<AtomicBool>,
    signal: mpsc::SyncSender<()>,
    thread: Option<JoinHandle<()>>,
    waiting_for_launch: Arc<AtomicBool>,
}

impl SessionUse {
    pub(crate) fn start(store: &CapabilityStateStore, group: &str) -> Self {
        Self {
            pins: Mutex::default(),
            worker: Waiter::start(store, group, false),
        }
    }

    pub(crate) fn retain(&self, active: &Arc<PolicyUse>) {
        if let Some(worker) = &self.worker {
            worker.notify();
        }
        self.pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(active.profile.clone())
            .or_insert_with(|| Arc::clone(active));
    }
}

pub(super) fn policy_slot(profile: &str) -> u32 {
    let hash = super::state::journal::digest(profile.as_bytes());
    FIRST_PROFILE + (u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]) >> 1)
}

impl PolicyUse {
    pub(crate) fn launch_ready(&self) {
        if let Some(worker) = &self.worker {
            worker.notify();
        }
    }

    // Called while the launch owns byte zero, before preparing any ACLs.
    pub(crate) fn acquire(
        state: &mut CapabilityStateSession<'_>,
        profile: &str,
        group: &str,
        session: bool,
    ) -> Result<Arc<Self>, CapabilityStateStoreError> {
        let store = state.store;
        let pin = store.range(policy_slot(profile), false)?;
        let mut due = false;
        let now = database::now();
        if let Some(mut data) = state.launch_maintenance()? {
            let elapsed = now.saturating_sub(data.last_activity);
            // Use the start of a new burst to service short-lived CLI clients.
            // The first caller after a quiet interval need not remain resident.
            if !session
                && now >= data.next_check
                && let Ok(settings) = read_settings(store.directory(), &store.owner_sid)
            {
                due = settings.enabled() && elapsed >= u64::from(settings.idle_seconds());
            }
            let changed = touch(&mut data, profile, now);
            if changed {
                state.database.save_maintenance(&data)?;
            }
        }
        Ok(Arc::new(Self {
            profile: profile.to_owned(),
            _pin: pin,
            worker: if due {
                Waiter::start(store, group, true)
            } else {
                None
            },
        }))
    }
}

// A new policy is seeded at checkpoint. Coalesce metadata writes across
// commands. Only an idle policy without a live lease can ever be reclaimed.
fn touch(data: &mut Maintenance, profile: &str, now: u64) -> bool {
    let mut changed = now.saturating_sub(data.last_activity) >= RETRY;
    if changed {
        data.last_activity = now;
    }
    if let Some(last) = data.used.get_mut(profile)
        && now.saturating_sub(*last) >= RETRY
    {
        *last = now;
        changed = true;
    }
    changed
}

impl Waiter {
    fn notify(&self) {
        if self.waiting_for_launch.swap(false, Ordering::AcqRel) {
            let _ = self.signal.try_send(());
        }
    }

    fn start(store: &CapabilityStateStore, group: &str, burst: bool) -> Option<Arc<Self>> {
        let directory = NativePathKey::new(store.directory());
        let mut waiters = WAITERS.lock().ok()?;
        waiters.retain(|entry| entry.strong_count() > 0);
        if let Some(current) = waiters
            .iter()
            .filter_map(Weak::upgrade)
            .find(|w| w.directory == directory)
        {
            let _ = current.signal.try_send(());
            return Some(current);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let closed = Arc::clone(&stop);
        let (signal, wake) = mpsc::sync_channel(1);
        let store = store.clone();
        let group = group.to_owned();
        let waiting_for_launch = Arc::new(AtomicBool::new(burst));
        let waiting = Arc::clone(&waiting_for_launch);
        let thread = thread::Builder::new()
            .name("cageforge-acl".into())
            .spawn(move || {
                lower_priority();
                // A short-lived OneShot creates its waiter under the mutation
                // lock. Start only after the launch releases it.
                if burst && wake.recv().is_err() {
                    return;
                }
                let mut retry = 1;
                let mut fresh_burst = burst;
                while !closed.load(Ordering::Acquire) {
                    waiting.store(true, Ordering::Release);
                    let delay = match run(&store, &group, &closed, std::mem::take(&mut fresh_burst))
                    {
                        Some(delay) => {
                            retry = 1;
                            waiting.store(false, Ordering::Release);
                            delay.max(1)
                        }
                        None => {
                            let delay = retry;
                            retry = (retry * 2).min(RETRY);
                            delay
                        }
                    };
                    match wake.recv_timeout(Duration::from_secs(delay.min(DAY))) {
                        // A real launch woke us. Back off only on consecutive
                        // failures, never in proportion to the burst length.
                        Ok(()) => retry = 1,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
            })
            .ok()?;
        let waiter = Arc::new(Self {
            directory,
            stop,
            signal,
            thread: Some(thread),
            waiting_for_launch,
        });
        waiters.push(Arc::downgrade(&waiter));
        Some(waiter)
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.signal.try_send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[allow(unsafe_code)]
fn lower_priority() {
    // SAFETY: the pseudo-handle refers only to this worker thread.
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

fn candidates(
    data: &mut Maintenance,
    settings: &WindowsMaintenanceSettings,
    bytes: u64,
    now: u64,
) -> Vec<String> {
    data.pressure = bytes > u64::from(settings.max_database_mib()) * MIB
        || data.pressure && bytes > u64::from(settings.target_database_mib()) * MIB;
    let expire = u64::from(settings.unused_days()) * DAY;
    let mut policies = Vec::new();
    for (profile, &last) in &data.used {
        let age = now.saturating_sub(last);
        if age >= expire {
            data.legacy.remove(profile);
        } else if !data.pressure || data.legacy.contains(profile) || age < RETRY {
            continue;
        }
        policies.push((last, profile.clone()));
    }
    policies.sort_unstable();
    policies.into_iter().map(|(_, key)| key).collect()
}

fn run(store: &CapabilityStateStore, group: &str, stop: &AtomicBool, burst: bool) -> Option<u64> {
    let _worker = store.range(WORKER, true).ok()?;
    let mut skipped = BTreeSet::new();
    let mut blocked = std::collections::HashSet::new();
    let mut selected_before = None;
    let mut deferred = std::collections::HashSet::new();
    loop {
        // Keep a foreground request latched until byte zero is returned.
        // A cancelled child scan is a yield, never a permission conflict.
        let interrupted = Cell::new(false);
        let yield_now = || {
            if !interrupted.get()
                && (stop.load(Ordering::Acquire) || store.range(FOREGROUND, true).is_err())
            {
                interrupted.set(true);
            }
            interrupted.get()
        };
        if yield_now() {
            return Some(AFTER_FOREGROUND);
        }
        let settings = read_settings(store.directory(), &store.owner_sid).ok()?;
        let interval = u64::from(settings.check_interval_hours()) * 3600;
        if !settings.enabled() {
            return Some(interval);
        }
        let (lock, db) = store.idle_database()?;
        let mut data = db.maintenance().ok()??;
        let now = database::now();
        let next = data
            .next_check
            .min(data.last_cleanup.unwrap_or(now).saturating_add(interval));
        if next > now {
            return Some(next - now);
        }
        if !burst {
            let quiet = data
                .last_activity
                .saturating_add(u64::from(settings.idle_seconds()));
            if quiet > now && data.last_activity <= now {
                return Some(quiet - now);
            }
        }
        let bytes = db.image_len()? as u64;
        let before = (data.pressure, data.legacy.len());
        let policies = candidates(&mut data, &settings, bytes, now);
        let mut selected = None;
        for key in policies {
            if skipped.contains(&key) {
                continue;
            }
            // New readers must own byte zero first. Release the probe now
            // so it can never outlive that lock, even on an error path.
            if store.range(policy_slot(&key), true).is_ok() {
                selected = Some(key);
                break;
            }
        }
        let Some(profile) = selected else {
            data.last_cleanup = Some(now);
            data.next_check = now.saturating_add(interval);
            data.deferred = deferred.len() as u64;
            db.save_maintenance(&data).ok()?;
            return Some(interval);
        };
        if before != (data.pressure, data.legacy.len()) {
            db.save_maintenance(&data).ok()?;
        }
        let mut session = store.background_session(lock, db).ok()?;
        if session.metadata().unassigned {
            data.last_cleanup = Some(now);
            data.next_check = now.saturating_add(interval);
            data.deferred = session.record_count() as u64;
            session.database.save_maintenance(&data).ok()?;
            session.finish().ok()?;
            return Some(interval);
        }
        if selected_before.as_ref() != Some(&profile) {
            blocked.clear();
            selected_before = Some(profile.clone());
        }
        let result = FilesystemAclEnforcement::retire_unused(
            &mut session,
            group,
            &profile,
            &mut blocked,
            &yield_now,
        )
        .ok()?;
        session.finish().ok()?;
        match result {
            Some(0) => blocked.clear(),
            Some(_) => {
                deferred.extend(blocked.drain());
                skipped.insert(profile);
            }
            // The caller just asked us to yield. Recheck the configured
            // quiet period promptly once it has the lock.
            None if yield_now() => return Some(AFTER_FOREGROUND),
            None => thread::yield_now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> WindowsMaintenanceSettings {
        WindowsMaintenanceSettings::from_revision("")
    }

    #[test]
    fn pressure_stops_at_target_and_migration_grace_survives_pressure() {
        let mut data = Maintenance::default();
        let now = 40 * DAY;
        for (name, age) in [
            ("a", 20 * DAY),
            ("b", 21 * DAY),
            ("recent", 1),
            ("future", 0),
            ("legacy", 30 * DAY - 1),
            ("expired", 30 * DAY),
        ] {
            data.used.insert(name.into(), now - age);
        }
        data.legacy.insert("legacy".into());
        data.legacy.insert("expired".into());
        data.used.insert("future".into(), now + DAY);
        let settings = defaults();
        assert_eq!(
            candidates(&mut data, &settings, 512 * MIB, now),
            ["expired"]
        );
        for bytes in [512 * MIB + 1, 500 * MIB, 384 * MIB + 1] {
            assert_eq!(
                candidates(&mut data, &settings, bytes, now),
                ["expired", "b", "a"]
            );
        }
        assert_eq!(
            candidates(&mut data, &settings, 384 * MIB, now + 1),
            ["expired", "legacy"]
        );
        assert!(!data.pressure);
        assert!(data.legacy.is_empty());
    }

    #[test]
    fn short_bursts_touch_policy_once_and_clock_rollback_does_not_age_it() {
        let mut data = Maintenance::default();
        data.used.insert("a".into(), 1);
        assert!(touch(&mut data, "a", DAY));
        for tick in 0..RETRY {
            assert!(!touch(&mut data, "a", DAY + tick));
        }
        assert!(!touch(&mut data, "a", DAY - 1));
        assert_eq!(data.used["a"], DAY);
        assert!(touch(&mut data, "a", DAY + RETRY));
        assert_eq!(data.last_activity, DAY + RETRY);
        assert_eq!(data.used["a"], DAY + RETRY);
        assert_eq!(data.used.len(), 1);
    }

    #[test]
    fn one_writer_and_independent_process_tree_leases_do_not_exclude_launches() {
        let (_dir, store) = crate::capability::store::test_store();
        let writer = store.range(WORKER, true).unwrap();
        assert!(store.range(WORKER, true).is_err());
        let first = store.acquire_active_lease().unwrap();
        let first_tree = store.range(policy_slot("a"), false).unwrap();
        let second_tree = store.range(policy_slot("a"), false).unwrap();
        let next = store.range(policy_slot("b"), false).unwrap();
        assert!(store.range(policy_slot("a"), true).is_err());
        assert!(store.range(policy_slot("b"), true).is_err());
        assert!(store.range(policy_slot("c"), true).is_ok());
        drop(first_tree);
        assert!(store.range(policy_slot("a"), true).is_err());
        drop(second_tree);
        assert!(store.range(policy_slot("a"), true).is_ok());
        let waiting = store.range(FOREGROUND, false).unwrap();
        assert!(store.range(FOREGROUND, true).is_err());
        assert!(store.acquire_active_lease().is_ok());
        assert!(store.acquire_uninstall_guard().is_err());
        drop((waiting, first, next, writer));
        assert!(store.acquire_uninstall_guard().is_ok());
    }
}
