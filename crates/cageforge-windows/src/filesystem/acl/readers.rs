// SPDX-License-Identifier: Apache-2.0

//! Per-plan reader selection. Scheduling observes load and completed batches
//! only. No names, permissions or verification results survive a launch.

use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetCurrentProcess, GetProcessTimes,
    GetSystemTimes,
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

// Directory groups compete for the same volume. Calibrate on this tree,
// separately from readers that share a pinned top-level directory.
#[derive(Default)]
pub(super) struct DirectoryBudget {
    last: Option<CpuTimes>,
    serial: Option<Cost>,
    parallel: bool,
    // One unit per file verified serially. May be negative after a
    // parallel window consumes more CPU than its allowance.
    credit: f64,
}

#[derive(Clone, Copy)]
struct Cost {
    wall: f64,
    cpu: f64,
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

pub(super) struct Sample {
    started: Instant,
    cpu: u64,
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

impl DirectoryBudget {
    pub(super) fn calibrating(&self) -> bool {
        self.serial.is_none()
    }

    pub(super) fn select(&mut self, files: usize, directories: usize) -> usize {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        let now = CpuTimes::sample(cpus);
        let idle = self
            .last
            .as_ref()
            .zip(now.as_ref())
            .and_then(|(a, b)| a.idle_cpus(b, cpus));
        self.last = now;
        self.choose(files, directories, cpus, idle)
    }

    fn choose(
        &mut self,
        files: usize,
        directories: usize,
        cpus: usize,
        idle: Option<usize>,
    ) -> usize {
        // Admit one helper only after at least as much serial work.
        // A slow timing sample cannot grant extra workers or file credit.
        self.parallel = directories > 1
            && files >= 2 * FILES_PER_READER
            && self.serial.is_some()
            && self.credit >= files as f64
            && idle.is_some_and(|free| free > cpus.div_ceil(4));
        1 + usize::from(self.parallel)
    }

    pub(super) fn completed(&mut self, sample: Option<Sample>, files: usize) {
        let Some(cost) = sample.and_then(|sample| sample.cost(files)) else {
            self.serial = None;
            self.parallel = false;
            self.credit = 0.0;
            return;
        };
        self.record(cost, files);
    }

    fn record(&mut self, cost: Cost, files: usize) {
        // Target at most ten percent extra CPU across comparable windows.
        // A cheap sample cannot authorize more than half the work in
        // parallel. Extra CPU or poor throughput requires more serial work.
        const ALLOWANCE: f64 = 0.10;
        if self.parallel {
            if let Some(serial) = self.serial {
                let cpu = cost.cpu / serial.cpu;
                let wall = cost.wall / serial.wall;
                let charge = (cpu - 1.0) / ALLOWANCE - 1.0;
                let minimum = if wall >= 1.0 || cpu * wall >= 1.0 {
                    2.0
                } else {
                    1.0
                };
                self.credit -= files as f64 * charge.max(minimum);
            }
        } else {
            // All process threads contribute to the CPU counter. A single
            // reader cannot contribute more than its own wall time.
            let cpu = cost.cpu.min(cost.wall);
            let serial = Cost {
                cpu,
                wall: cost.wall,
            };
            self.serial = Some(self.serial.map_or(serial, |old| Cost {
                cpu: (old.cpu + cpu) / 2.0,
                wall: (old.wall + cost.wall) / 2.0,
            }));
            self.credit = (self.credit + files as f64).min(2.0 * files as f64);
        }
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

impl Sample {
    pub(super) fn start() -> Option<Self> {
        Some(Self {
            cpu: process_cpu()?,
            started: Instant::now(),
        })
    }

    fn cost(self, files: usize) -> Option<Cost> {
        let cpu = process_cpu()?.checked_sub(self.cpu)?;
        let wall = self.started.elapsed();
        if cpu == 0 || wall.is_zero() || files == 0 {
            return None;
        }
        Some(Cost {
            cpu: cpu as f64 / 10_000_000.0 / files as f64,
            wall: wall.as_secs_f64() / files as f64,
        })
    }
}

#[allow(unsafe_code)]
fn process_cpu() -> Option<u64> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the current process pseudo-handle is valid and each output
    // points to a distinct writable FILETIME for this synchronous call.
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return None;
    }
    let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    ticks(kernel).checked_add(ticks(user))
}

fn fallback_readers(paths: usize, parallelism: usize) -> usize {
    (paths / FILES_PER_READER)
        .min(parallelism / 2)
        .clamp(1, MAX_FALLBACK_READERS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_parallelism_requires_serial_credit_and_free_capacity() {
        let mut b = DirectoryBudget::default();
        let cost = Cost {
            cpu: 1.0,
            wall: 1.0,
        };
        assert_eq!(b.choose(4096, 8, 8, Some(8)), 1);
        b.record(cost, 4096);
        for (files, dirs, free) in [
            (8192, 8, Some(8)),
            (4096, 1, Some(8)),
            (4096, 8, Some(2)),
            (4096, 8, None),
            (512, 8, Some(8)),
        ] {
            assert_eq!(b.choose(files, dirs, 8, free), 1);
        }
        assert_eq!(b.choose(4096, 8, 8, Some(8)), 2);
        b.record(
            Cost {
                cpu: 1.4,
                wall: 0.5,
            },
            4096,
        );
        assert!(b.credit < 0.0);
        assert_eq!(b.choose(4096, 8, 8, Some(8)), 1);
        b.record(cost, 4096);
        assert_eq!(b.choose(4096, 8, 8, Some(8)), 1);
        b.completed(None, 4096);
        assert!(b.calibrating());
    }

    #[test]
    fn even_an_optimistic_sample_cannot_parallelize_a_majority() {
        let mut b = DirectoryBudget::default();
        let mut total = 0;
        let mut parallel = 0;
        for n in [3000, 16000, 16000, 1024, 2048, 5120, 8192, 8192, 4096, 4096] {
            let readers = b.choose(n, 30, 64, Some(64));
            assert!(readers <= 2);
            if readers == 2 {
                parallel += n;
            }
            total += n;
            assert!(parallel * 2 <= total);
            let cost = if readers == 2 { 0.1 } else { 1.0 };
            b.record(
                Cost {
                    cpu: cost,
                    wall: cost,
                },
                n,
            );
        }
        assert!(parallel > 0);
    }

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
