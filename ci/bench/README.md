# Measure the Rust library on Linux

Compare a checkout with v0.17.0 on the same host. The launch test runs a
copy of `/usr/bin/true` inside an offline Linux sandbox. Use a host that
supports the [Linux backend](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md)
and a temporary filesystem that allows execution. Install `jq`, Bubblewrap
and the [source build prerequisites](https://github.com/m62624/cageforge/blob/main/ci/README.md#build-from-a-git-checkout).

## Run

Start in the repository root in Bash. These commands create a detached
worktree and private output directory. Use the same Rust toolchain and
the current benchmark driver for both release builds.

```bash
set -euo pipefail
out=$(realpath "$(mktemp -d)")
echo "$out"
git worktree add --detach "$out/base" v0.17.0
for root in "$out/base" "$PWD"; do
    (cd "$root" && python3 ci/dist/prepare-native-helpers.py)
done
bash ci/bench/library.sh "$out/base" "$out/bench017" previous
bash ci/bench/library.sh . "$out/bench018"
git worktree remove "$out/base"
```

Keep this shell open. Record the revisions, `rustc -Vv`, `uname -a`, CPU
model, background load and filesystem for `${TMPDIR:-/tmp}`. The second
round reverses the order to check for drift. Run on an idle machine.

```bash
cd "$out"
for first in 017 018; do
    order=(017 018)
    if [[ $first == 018 ]]; then order=(018 017); fi
    dir=first-$first
    export XDG_CACHE_HOME="$out/$dir/cache"
    mkdir -p "$XDG_CACHE_HOME"/{017,018}
    for b in "${order[@]}"; do
        for n in 2 128; do
            XDG_DATA_HOME="$XDG_CACHE_HOME/$b" ./bench$b ownership "$n"
        done > "$dir/ownership-$b.csv"
    done
    for size in 1 10 50 100 250 500; do
        for b in "${order[@]}"; do
            XDG_DATA_HOME="$XDG_CACHE_HOME/$b" ./bench$b launch "$size" > "$dir/launch-$b-$size.csv"
        done
    done
done
for mode in buffer read-count; do
    for size in 1 10 50 100 250 500; do
        for kib in 32 64 128 256 1024; do
            for workers in 1 4; do
                "$out/bench017" "$mode" "$size" "$kib" "$workers"
            done
        done
    done > "$out/$mode.csv"
done
```

## What each run measures

- `ownership` records 11 batches per operation. Size counts arguments,
  environment variables or rules in the relevant fixture. `reuse` clones
  a sandbox. `plan` rebuilds arguments and environment on v0.17.0 and
  reuses a prepared command on the current API. Compare `command_clone`
  and `plan_clone` for the cost of copying existing values.
- `launch` records 12 commands in one session. Each builds a request,
  checks it, approves one launch, spawns the child and waits for success.
  File preparation and session creation happen outside the timer.
- `buffer` records eight batches of standalone streaming SHA-256. Each
  worker opens and reads the whole file. Four workers include thread
  creation and joining. This loop is identical across the two builds.
- `read-count` runs the same stream once separately. Each CSV row holds
  the label, file MiB, buffer KiB, workers, raw Linux `syscr` delta,
  counter overhead and adjusted calls. Two consecutive samples measure
  the overhead. Expect one final EOF read per worker in addition to the
  data reads. Short reads or unrelated calls can increase the count.

## Read the samples

Each timed mode writes CSV rows without a header. Use this column order.

```text
sample,label,size,iterations,wall_ns,cpu_ns,allocations,allocated_bytes,rchar,read_bytes,peak_rss_kib
```

Check the two rounds separately, then pool samples by build, label and
size. Divide batch totals by iterations before taking the median. Use
the maximum for peak RSS. For nearest-rank p95,
take sorted value number `ceil(0.95 × sample_count)`, counting from one.
With both rounds this selects the second highest of 22 or 24 samples.
For eight buffer samples it selects the maximum. Keep the first sample.

Wall time includes waiting. Process CPU covers all caller threads and
excludes helper and child CPU. The Rust allocator counts calls and
cumulative requested bytes, including temporary buffers. Linux `VmHWM`
is the process high-water mark across all preceding operations.

File size is in MiB. The driver extends a fresh copy with a sparse tail.
It never flushes the page cache. Linux `rchar` includes other reads such
as the counters themselves. Estimate full passes from the change in
`rchar` divided by the change in file bytes across sizes. Check the
corresponding code path before assigning a cause. `read_bytes` measures
storage reads attributed by Linux. A zero value says nothing about how
fast an uncached program would launch from disk.
