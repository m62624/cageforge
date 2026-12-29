// SPDX-License-Identifier: Apache-2.0

//! Network accounting shared by all policy generations of one session.
//! The session publishes a limit change under the same lock used by relay
//! admission. Never hold that lock over I/O or call back into the session.

use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard};

use cageforge_policy::NetworkLimits;

/// The trusted controller for a single session's proxy traffic.
///
/// Supply a [meter](Self::meter) to each composition for this session. Keep
/// the controller with the owner that reviews and applies limit changes.
pub struct SessionBudget {
    meter: NetworkMeter,
}

/// A gateway's handle to shared usage. Clones share both counters.
///
/// Equality identifies the same counters and the same mandatory limits.
/// Charging bytes or changing the session settings preserves that identity.
#[derive(Clone)]
pub struct NetworkMeter {
    shared: Arc<Mutex<Usage>>,
    ceiling: NetworkLimits,
}

/// One admitted ingress connection. Dropping the permit releases its slot.
#[must_use = "keep this permit until the connection handler finishes"]
pub struct NetworkPermit<'a> {
    meter: &'a NetworkMeter,
}

struct Usage {
    limits: NetworkLimits,
    counters: NetworkUsage,
}

/// A consistent snapshot of one session's proxy counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetworkUsage {
    /// Payload bytes admitted for forwarding since the session started.
    pub bytes: u64,
    /// Open ingress connections, including handshakes.
    pub connections: usize,
}

impl SessionBudget {
    /// Start with no traffic and no open connections.
    pub fn new(limits: NetworkLimits) -> Self {
        Self {
            meter: NetworkMeter {
                shared: Arc::new(Mutex::new(Usage {
                    limits,
                    counters: NetworkUsage::default(),
                })),
                ceiling: NetworkLimits::default(),
            },
        }
    }

    /// Publish both limits at once. Keep bytes already charged and live
    /// connections. Each meter also respects its immutable owner ceiling.
    pub fn set_limits(&self, limits: NetworkLimits) {
        self.meter.usage().limits = limits;
    }

    /// Share usage with a gateway without giving it control of the limits.
    pub fn meter(&self) -> NetworkMeter {
        self.meter.clone()
    }
}

impl NetworkMeter {
    pub(crate) fn capped(mut self, limits: NetworkLimits) -> Self {
        self.ceiling = self.ceiling.intersect(limits);
        self
    }

    fn usage(&self) -> MutexGuard<'_, Usage> {
        self.shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Read both counters at one instant, including all open gateways.
    pub fn usage_snapshot(&self) -> NetworkUsage {
        self.usage().counters
    }

    /// Payload admitted in both directions, including before the last limit change.
    pub fn transferred_bytes(&self) -> u64 {
        self.usage_snapshot().bytes
    }

    /// Number of connections holding a session slot, including handshakes.
    pub fn active_connections(&self) -> usize {
        self.usage_snapshot().connections
    }

    /// Reserve a connection slot until the returned permit is dropped.
    /// Returns `None` when the session cannot admit another connection.
    pub fn try_connect(&self) -> Option<NetworkPermit<'_>> {
        let mut usage = self.usage();
        if let Some(limit) = self.ceiling.intersect(usage.limits).connections
            && usage.counters.connections >= limit.get() as usize
        {
            return None;
        }
        usage.counters.connections = usage.counters.connections.checked_add(1)?;
        Some(NetworkPermit { meter: self })
    }

    /// Admit an entire payload chunk before writing it. A rejected chunk
    /// consumes no bytes and returns the effective limit. An admitted chunk
    /// remains charged if delivery later fails.
    pub fn try_charge(&self, bytes: u64) -> Result<(), NonZeroU64> {
        let mut usage = self.usage();
        if let Some(limit) = self.ceiling.intersect(usage.limits).bytes
            && bytes > limit.get().saturating_sub(usage.counters.bytes)
        {
            return Err(limit);
        }
        usage.counters.bytes = usage.counters.bytes.saturating_add(bytes);
        Ok(())
    }
}

impl std::fmt::Debug for NetworkMeter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkMeter")
            .field("ceiling", &self.ceiling)
            .finish_non_exhaustive()
    }
}

impl PartialEq for NetworkMeter {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared) && self.ceiling == other.ceiling
    }
}

impl Eq for NetworkMeter {}

impl Drop for NetworkPermit<'_> {
    fn drop(&mut self) {
        self.meter.usage().counters.connections -= 1;
    }
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroU64};
    use std::sync::Barrier;

    use cageforge_policy::NetworkLimits;

    use super::{NetworkUsage, SessionBudget};

    fn limits(bytes: u64, connections: u32) -> NetworkLimits {
        NetworkLimits {
            bytes: NonZeroU64::new(bytes),
            connections: NonZeroU32::new(connections),
        }
    }

    #[test]
    fn a_raise_never_lifts_the_original_cap_for_old_meters() {
        let initial = limits(5, 1);
        let budget = SessionBudget::new(initial);
        let old = budget.meter().capped(initial);
        let slot = old.try_connect().unwrap();
        old.try_charge(5).unwrap();
        budget.set_limits(limits(12, 3));
        assert_eq!(old.try_charge(1), Err(initial.bytes.unwrap()));
        assert!(old.try_connect().is_none());
        let new = budget.meter().capped(limits(12, 3));
        let second = new.try_connect().unwrap();
        new.try_charge(7).unwrap();
        let snapshot = old.usage_snapshot();
        assert_eq!(
            snapshot,
            NetworkUsage {
                bytes: 12,
                connections: 2
            }
        );
        assert_eq!(old.transferred_bytes(), 12);
        assert_eq!(old.active_connections(), 2);
        assert_eq!(old, old.clone());
        assert_ne!(old, new);
        assert_ne!(old, SessionBudget::new(initial).meter().capped(initial));

        budget.set_limits(limits(1, 1));
        assert_eq!(old.try_charge(1), Err(NonZeroU64::MIN));
        assert_eq!(new.try_charge(1), Err(NonZeroU64::MIN));
        drop(slot);
        assert!(new.try_connect().is_none());
        drop(second);
        assert!(new.try_connect().is_some());
        assert_eq!(old.active_connections(), 0);
        assert_eq!(snapshot.connections, 2);
    }

    #[test]
    fn unlimited_traffic_is_retained_and_cannot_wrap_under_a_new_cap() {
        let budget = SessionBudget::new(NetworkLimits::default());
        let meter = budget.meter();
        meter.try_charge(u64::MAX - 1).unwrap();
        budget.set_limits(limits(u64::MAX, 1));
        assert_eq!(meter.try_charge(2), Err(NonZeroU64::MAX));
        meter.try_charge(1).unwrap();
        budget.set_limits(NetworkLimits::default());
        meter.try_charge(1).unwrap();
        budget.set_limits(limits(u64::MAX, 1));
        assert_eq!(meter.transferred_bytes(), u64::MAX);
        assert_eq!(meter.try_charge(1), Err(NonZeroU64::MAX));
    }

    #[test]
    fn simultaneous_gateways_cannot_spend_the_same_slot_or_bytes() {
        let budget = SessionBudget::new(limits(9, 3));
        let start = Barrier::new(8);
        let finish = Barrier::new(8);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let meter = budget.meter();
                        start.wait();
                        let slot = meter.try_connect();
                        let charged = meter.try_charge(2).is_ok();
                        finish.wait();
                        (usize::from(slot.is_some()), usize::from(charged))
                    })
                })
                .collect();
            let successes = workers
                .into_iter()
                .map(|t| t.join().unwrap())
                .fold((0, 0), |(open, charged), (n, m)| (open + n, charged + m));
            assert_eq!(successes, (3, 4));
        });
        let meter = budget.meter();
        assert_eq!(meter.active_connections(), 0);
        assert_eq!(meter.transferred_bytes(), 8);
        meter.try_charge(1).unwrap();
        assert_eq!(meter.try_charge(1), Err(NonZeroU64::new(9).unwrap()));
    }
}
