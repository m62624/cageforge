// SPDX-License-Identifier: Apache-2.0

//! Per-plan reader selection. Scheduling observes load and completed batches
//! only. No names, permissions or verification results survive a launch.

use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetSystemTimes,
};

const MAX_READERS: usize = 8;
const MAX_FALLBACK_READERS: usize = 4;
pub(super) const FILES_PER_READER: usize = 512;

pub(super) struct ReaderBudget {
    cpus: usize,
    last: Option<CpuTimes>,
    previous: usize,
    costs: [BatchCost; MAX_READERS],
}

#[derive(Default)]
struct BatchCost {
    fastest: Option<Duration>,
    slowest: Duration,
    repeated: bool,
}

struct CpuTimes {
    idle: u64,
    total: u64,
}

impl ReaderBudget {
    // Take the first sample before discovery. Never wait for a measurement.
    pub(super) fn new() -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            cpus,
            last: CpuTimes::sample(cpus),
            previous: 1,
            costs: Default::default(),
        }
    }

    pub(super) fn select(&mut self, files: usize) -> usize {
        let work = (files / FILES_PER_READER).max(1);
        let baseline = fallback_readers(files, self.cpus);
        if work <= 1 {
            self.previous = 1;
            return 1;
        }
        let now = CpuTimes::sample(self.cpus);
        let idle = self
            .last
            .as_ref()
            .zip(now.as_ref())
            .and_then(|(a, b)| a.idle_cpus(b, self.cpus));
        self.last = now;
        let count = idle.map_or(baseline, |free| self.adjust(work, free));
        self.previous = count;
        count
    }

    fn adjust(&self, work: usize, idle: usize) -> usize {
        // Target a quarter of the machine in reserve. An idle-time sample
        // already includes the cost of the previous readers. Adjust by the
        // surplus or deficit instead of treating all busy CPUs as external.
        let reserve = self.cpus.div_ceil(4);
        let limit = self
            .cpus
            .saturating_sub(reserve)
            .clamp(1, MAX_READERS)
            .min(work);
        let proposed = (self.previous + idle)
            .saturating_sub(reserve)
            .clamp(1, limit);
        // Prefer a smaller pool only when repeated measurements on equal
        // full windows have disjoint ranges in its favour.
        (1..proposed)
            .find(|&n| self.costs[n - 1].faster_than(&self.costs[proposed - 1]))
            .unwrap_or(proposed)
    }

    pub(super) fn completed_window(&mut self, elapsed: Duration) {
        self.costs[self.previous - 1].record(elapsed);
    }
}

impl BatchCost {
    fn record(&mut self, elapsed: Duration) {
        self.repeated = self.fastest.is_some();
        self.fastest = Some(self.fastest.map_or(elapsed, |v| v.min(elapsed)));
        self.slowest = self.slowest.max(elapsed);
    }

    fn faster_than(&self, other: &Self) -> bool {
        self.repeated && other.repeated && other.fastest.is_some_and(|v| self.slowest < v)
    }
}

impl CpuTimes {
    #[allow(unsafe_code)]
    fn sample(cpus: usize) -> Option<Self> {
        // GetSystemTimes covers one processor group. Avoid interpreting host
        // idle time as process capacity under a smaller affinity or quota.
        if cpus <= 2
            || cpus > 64
            || unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) } as usize != cpus
        {
            return None;
        }
        let mut idle = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
        // Kernel time includes idle time.
        Some(Self {
            idle: ticks(idle),
            total: ticks(kernel).checked_add(ticks(user))?,
        })
    }

    fn idle_cpus(&self, now: &Self, cpus: usize) -> Option<usize> {
        let total = now.total.checked_sub(self.total)?;
        let idle = now.idle.checked_sub(self.idle)?;
        if total == 0 || idle > total {
            return None;
        }
        let rounded = (u128::from(idle) * cpus as u128 + u128::from(total / 2)) / u128::from(total);
        usize::try_from(rounded).ok()
    }
}

fn fallback_readers(paths: usize, parallelism: usize) -> usize {
    (paths / FILES_PER_READER)
        .min(parallelism / 2)
        .clamp(1, MAX_FALLBACK_READERS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(cpus: usize, previous: usize) -> ReaderBudget {
        ReaderBudget {
            cpus,
            previous,
            last: None,
            costs: Default::default(),
        }
    }

    #[test]
    fn capacity_reserves_headroom_and_reacts_to_load() {
        assert_eq!(budget(8, 1).adjust(32, 7), 6);
        assert_eq!(budget(8, 6).adjust(32, 0), 4);
        assert_eq!(budget(8, 4).adjust(32, 2), 4);
        assert_eq!(budget(8, 4).adjust(32, 0), 2);
        assert_eq!(budget(8, 2).adjust(32, 0), 1);
        assert_eq!(budget(8, 6).adjust(2, 8), 2);
        assert_eq!(budget(128, 1).adjust(32, 127), MAX_READERS);
        for cpus in 1..=128 {
            for idle in 0..=cpus {
                let n = budget(cpus, 4).adjust(32, idle);
                assert!((1..=MAX_READERS).contains(&n));
                assert!(n <= cpus.saturating_sub(cpus.div_ceil(4)).max(1));
            }
        }
    }

    #[test]
    fn measurement_requires_a_consistent_interval() {
        let start = CpuTimes {
            idle: 40,
            total: 100,
        };
        for (idle, total) in [(40, 100), (39, 110), (51, 110), (50, 90)] {
            assert_eq!(start.idle_cpus(&CpuTimes { idle, total }, 8), None);
        }
        assert_eq!(
            start.idle_cpus(
                &CpuTimes {
                    idle: 65,
                    total: 200
                },
                8
            ),
            Some(2)
        );
    }

    #[test]
    fn cost_comparison_requires_repeated_nonoverlapping_windows() {
        let mut r = budget(8, 4);
        r.completed_window(Duration::from_millis(50));
        r.previous = 6;
        r.completed_window(Duration::from_millis(80));
        r.completed_window(Duration::from_millis(90));
        assert_eq!(r.adjust(32, 2), 6);
        r.previous = 4;
        r.completed_window(Duration::from_millis(60));
        assert_eq!(r.adjust(32, 4), 4);
        r.completed_window(Duration::from_millis(85));
        assert_eq!(r.adjust(32, 4), 6);
    }
    #[test]
    fn fallback_readers_are_bounded_by_work_and_available_cpus() {
        assert_eq!(fallback_readers(64, 16), 1);
        assert_eq!(fallback_readers(2 * FILES_PER_READER, 16), 2);
        assert_eq!(fallback_readers(100_000, 1), 1);
        assert_eq!(fallback_readers(100_000, 4), 2);
        assert_eq!(fallback_readers(100_000, 128), MAX_FALLBACK_READERS);
    }
}
