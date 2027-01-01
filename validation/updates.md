# DNS availability and memory during subscription updates

[Issue #9](https://github.com/adwardo-dns/adwardo/issues/9) · Linux ARM64 · 2 January 2027

Replacing a two-million-rule subscription on disk took **426 ms** in Adwardo and **6,207 ms** in AdGuard Home (AGH) before all probes showed the new rules. Median peak process RSS was **36.8 MiB** and **832.3 MiB** respectively. The corresponding container peaks were **125.8 MiB** and **1,074.7 MiB**. Budget for the whole container when choosing a memory limit.

Both servers answered every measured question correctly at an offered load of 400 queries/s. All 48 windows ended with 2,000,000 enabled subscription rules and zero inferred skips. Skips are the difference between generated rules and the count reported by the filtering API. The probes sample the first and last rule in each list. They do not prove every rule matches.

## Replacement across three rounds

Values in each cell follow run order. The [raw observations](updates-arm64.jsonl) cover all four phases.

| Storage | Server | Peak RSS, MiB | Peak cgroup, MiB | DNS switch, ms |
| --- | --- | --- | --- | --- |
| disk | Adwardo | 36.8 / 35.9 / 37.9 | 125.8 / 124.6 / 126.6 | 424.3 / 427.5 / 425.6 |
| disk | AGH | 830.4 / 832.3 / 839.2 | 1,071.2 / 1,074.7 / 1,079.5 | 6,191.8 / 6,206.8 / 6,234.6 |
| tmpfs | Adwardo | 37.1 / 37.1 / 35.9 | 124.0 / 123.6 / 122.4 | 386.6 / 390.8 / 398.3 |
| tmpfs | AGH | 832.6 / 836.3 / 826.3 | 1,068.0 / 1,077.5 / 1,063.4 | 5,757.6 / 5,686.3 / 5,813.6 |

## Memory

RSS and cgroup columns show **before / peak / end of window** in MiB. Each number is the median of three runs. The last reading includes at least three seconds of DNS traffic after the update. It is a short-term observation. Reclamation may continue later.

| Storage | Phase | Server | RSS, MiB | Cgroup, MiB | Cache peak, MiB | Shmem peak, MiB |
| --- | --- | --- | --- | --- | --- | --- |
| disk | install | Adwardo | 4.3 / 20.7 / 20.7 | 6.7 / 66.5 / 66.4 | 46.6 | 0.0 |
| disk | install | AGH | 43.9 / 432.5 / 305.0 | 50.3 / 501.6 / 501.6 | 64.0 | 0.0 |
| disk | unchanged | Adwardo | 20.7 / 21.1 / 20.8 | 66.4 / 67.1 / 66.5 | 46.6 | 0.0 |
| disk | unchanged | AGH | 308.5 / 325.5 / 325.5 | 505.7 / 553.9 / 522.9 | 105.7 | 0.0 |
| disk | changed | Adwardo | 20.8 / 36.8 / 20.8 | 66.2 / 125.8 / 66.2 | 88.5 | 0.0 |
| disk | changed | AGH | 329.0 / 832.3 / 361.4 | 526.1 / 1,074.7 / 885.4 | 105.9 | 0.0 |
| disk | rejected | Adwardo | 20.8 / 21.1 / 20.8 | 66.2 / 85.7 / 66.4 | 64.6 | 0.0 |
| disk | rejected | AGH | 365.4 / 381.4 / 381.4 | 889.4 / 913.3 / 905.5 | 84.7 | 0.0 |
| tmpfs | install | Adwardo | 4.3 / 20.9 / 20.8 | 6.7 / 65.7 / 65.2 | 4.6 | 42.0 |
| tmpfs | install | AGH | 43.7 / 432.2 / 307.2 | 49.7 / 502.0 / 502.0 | 21.9 | 42.0 |
| tmpfs | unchanged | Adwardo | 20.8 / 21.1 / 20.8 | 65.1 / 65.8 / 65.2 | 4.6 | 42.0 |
| tmpfs | unchanged | AGH | 310.7 / 327.8 / 327.8 | 505.5 / 551.5 / 522.5 | 22.0 | 83.8 |
| tmpfs | changed | Adwardo | 20.8 / 37.1 / 20.9 | 65.1 / 123.6 / 65.6 | 4.6 | 83.9 |
| tmpfs | changed | AGH | 331.2 / 832.6 / 362.9 | 526.4 / 1,068.0 / 896.5 | 22.0 | 84.0 |
| tmpfs | rejected | Adwardo | 20.9 / 21.3 / 21.0 | 65.3 / 84.5 / 65.4 | 4.6 | 60.0 |
| tmpfs | rejected | AGH | 364.9 / 382.9 / 382.9 | 900.2 / 921.8 / 916.1 | 22.0 | 62.8 |

## Duration, CPU and writes

On disk, AGH acknowledged the initial installation after 1.61 seconds. All installation probes showed the new rules after 6.03 seconds. An API-only benchmark would miss most of that delay. An identical or interrupted transfer should never switch answers, so its switch time is blank.

| Storage | Phase | Server | API, ms | DNS switch, ms | CPU, s | Write bytes | Cancelled bytes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| disk | install | Adwardo | 385.6 | 403.9 | 1.53 | 44,011,520 | 0 |
| disk | install | AGH | 1,607.7 | 6,034.9 | 8.20 | 44,007,424 | 0 |
| disk | unchanged | Adwardo | 90.3 | – | 0.56 | 0 | 0 |
| disk | unchanged | AGH | 1,553.8 | – | 2.34 | 44,003,328 | 44,003,328 |
| disk | changed | Adwardo | 411.9 | 425.6 | 1.58 | 44,007,424 | 0 |
| disk | changed | AGH | 6,301.6 | 6,206.8 | 8.49 | 44,003,328 | 0 |
| disk | rejected | Adwardo | 58.6 | – | 0.54 | 22,003,712 | 22,003,712 |
| disk | rejected | AGH | 796.2 | – | 1.58 | 22,003,712 | 22,003,712 |
| tmpfs | install | Adwardo | 352.6 | 369.1 | 1.52 | 0 | 0 |
| tmpfs | install | AGH | 1,106.3 | 5,443.0 | 7.66 | 0 | 0 |
| tmpfs | unchanged | Adwardo | 90.0 | – | 0.52 | 0 | 0 |
| tmpfs | unchanged | AGH | 1,099.2 | – | 1.97 | 0 | 0 |
| tmpfs | changed | Adwardo | 383.7 | 390.8 | 1.55 | 0 | 0 |
| tmpfs | changed | AGH | 5,854.5 | 5,757.6 | 8.12 | 0 | 0 |
| tmpfs | rejected | Adwardo | 61.3 | – | 0.55 | 0 | 0 |
| tmpfs | rejected | AGH | 568.7 | – | 1.38 | 0 | 0 |

An identical disk refresh charged no block writes to Adwardo. Linux charged AGH 44,003,328 bytes and recorded the same amount cancelled. For a half transfer both servers incurred 22,003,712 bytes and matching cancellations. The tmpfs runs still copied data into memory. Zero block writes there are expected.

## DNS availability

Adwardo answered 81,595 measured queries and AGH answered 81,594. **Zero timeouts and zero unexpected answers** across both. The truncated download returned HTTP 500 from Adwardo. AGH returned HTTP 200 with zero updates. Both kept serving B throughout all six failed downloads per server, including the names that only A blocked.

| Storage | Phase | Server | Correct/s | Full p50 / p95 / p99, µs | During p50 / p95 / p99, µs | Worst reply gap, ms | Worst send gap, ms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| disk | install | Adwardo | 400.0 | 437 / 2,274 / 5,416 | 197 / 354 / 675 | 27.69 | 27.40 |
| disk | install | AGH | 400.0 | 373 / 2,402 / 7,059 | 302 / 1,894 / 6,737 | 31.21 | 27.13 |
| disk | unchanged | Adwardo | 400.0 | 444 / 2,111 / 4,257 | 229 / 434 / 818 | 30.13 | 30.69 |
| disk | unchanged | AGH | 400.0 | 385 / 2,467 / 5,849 | 242 / 452 / 3,606 | 31.83 | 29.70 |
| disk | changed | Adwardo | 400.0 | 441 / 2,072 / 4,936 | 199 / 382 / 524 | 31.43 | 29.45 |
| disk | changed | AGH | 400.0 | 344 / 2,739 / 8,666 | 262 / 2,924 / 10,143 | 20.65 | 11.92 |
| disk | rejected | Adwardo | 400.0 | 433 / 2,103 / 5,240 | 226 / 430 / 718 | 20.57 | 19.95 |
| disk | rejected | AGH | 400.0 | 413 / 2,104 / 5,592 | 238 / 457 / 6,712 | 30.21 | 27.78 |
| tmpfs | install | Adwardo | 400.0 | 445 / 2,334 / 6,075 | 225 / 441 / 794 | 27.72 | 27.34 |
| tmpfs | install | AGH | 400.0 | 360 / 2,518 / 6,422 | 274 / 1,856 / 6,466 | 34.80 | 33.15 |
| tmpfs | unchanged | Adwardo | 400.0 | 367 / 1,980 / 4,187 | 245 / 420 / 1,198 | 28.20 | 25.50 |
| tmpfs | unchanged | AGH | 400.0 | 415 / 2,405 / 5,334 | 237 / 446 / 3,836 | 27.53 | 27.74 |
| tmpfs | changed | Adwardo | 399.9 | 447 / 2,361 / 5,630 | 198 / 418 / 905 | 25.18 | 23.48 |
| tmpfs | changed | AGH | 400.0 | 349 / 2,946 / 8,026 | 275 / 3,099 / 10,177 | 19.35 | 13.73 |
| tmpfs | rejected | Adwardo | 400.0 | 452 / 2,094 / 6,095 | 217 / 364 / 382 | 13.96 | 10.54 |
| tmpfs | rejected | AGH | 400.0 | 402 / 2,452 / 6,772 | 235 / 483 / 5,724 | 19.31 | 15.52 |

Gap columns show the largest interval between correct replies and between sends across all three runs, including window boundaries. They include the 2.5 ms query spacing and scheduling delays on the test host. The longest reply gap was 34.80 ms. The longest send gap was 33.15 ms. These gaps alone cannot establish a DNS outage. During the operations themselves the longest reply gap was 20.65 ms.

The full window includes time after the switch. During-operation percentiles use only queries sent before the operation finished. Short operations have few samples, down to 23 queries for an interrupted Adwardo download. Use the full windows for a common time basis. This fixed load does not measure maximum throughput.

## Separate 128 MiB pressure test

In [one disk round with no swap](updates-128m.jsonl), Adwardo completed all four phases with 13,600 correct replies. It switched to B after 430 ms. Replacement peaked at 35.9 MiB RSS and 124.4 MiB in the cgroup. AGH was OOM-killed during installation (Docker `OOMKilled`, exit 137). No complete AGH phase or DNS statistics survived in that run. The driver reports this failure and exits nonzero. The failed run is excluded from all tables above.

The 128 MiB run also illustrates the limits of write accounting. Adwardo's interrupted download charged 22,003,712 bytes, of which only 1,687,552 were cancelled. The 2 GiB runs cancelled the full amount. Storage pressure, writeback timing and filesystem behavior matter. This single run does not establish a safe memory limit for a router.

## Reproduce

Use the [local build prerequisites](../README.md#local-trial), Python 3.11+, Go 1.27.5, Rust 1.101.0 and native ARM64 Docker with cgroup v2. Make CPUs 0–3 available. Allow at least 2 GiB for one resolver plus space for Docker and the test driver. On macOS install the Xcode command line tools. Run from the repository root with a clean build tree. Choose a new output file for each run.

The driver builds the current checkout. To reproduce the recorded source revision after later changes, first put the three benchmark files in a detached worktree at the recorded commit.

```sh
git worktree add --detach work/updates-9ffae0a 9ffae0a37d5c65f166ba49948748edb2da6dd46d07f7f46246d22f563c481c9e
cp validation/updates.py validation/update_probe.py validation/test_updates.py work/updates-9ffae0a/validation/
cd work/updates-9ffae0a
```

Run the following from the chosen tree.

```sh
pnpm --dir crates/adwardo/ui install --frozen-lockfile
rustup target add aarch64-unknown-linux-musl
rustup component add llvm-tools-preview
# Skip cloning if this clean checkout already exists.
git clone https://github.com/AdguardTeam/AdGuardHome.git work/AdGuardHome
git -C work/AdGuardHome checkout --detach 36a052686c3f75b4f122d61d190e04d007413aa0

python3 -B validation/test_updates.py
python3 -B validation/updates.py --out work/updates.jsonl
# Separate pressure test. A resource failure produces a nonzero exit.
python3 -B validation/updates.py --memory 128 --storage disk --rounds 1 --out work/limit.jsonl
```

For a quick functional run use `--rules 10000 --storage disk --rounds 1 --seconds 3`. The [driver](updates.py) builds the current Adwardo checkout and verifies the AGH and urlfilter pins through [the existing build helpers](run.py). The [probe](update_probe.py) uses the [same DNS wire checks](server.py) as the server suite. The first JSON line captures the revisions, toolchains, Docker environment, image digests, binary hashes and input hashes. Each following line is one resolver, storage mode, round and phase.

## Workload

- The recorded runs used Adwardo `9ffae0a` (stripped release build) and [AdGuard Home `36a0526`](https://github.com/AdguardTeam/AdGuardHome/tree/36a052686c3f75b4f122d61d190e04d007413aa0) with urlfilter v0.23.4 (standard Go build, CGO disabled). The host was an Apple M1 Pro running Docker Desktop (Engine 29.10.2, LinuxKit 7.0.14), with 10 virtual CPUs and about 7.75 GiB of VM memory.
- Each resolver starts in a fresh unprivileged container with CPUs 0–1, a 2 GiB memory limit and no swap. Disk uses Docker's writable overlayfs layer. RAM uses a 256 MiB tmpfs at `/tmp` and a read-only root. All resolver state lives under `/tmp`. The two servers run sequentially, alternating order across rounds and storage modes.
- A second container shares the isolated loopback network and PID namespace. It serves the generated lists, supplies a local UDP upstream and samples the resolver. Its CPU set (2–3), memory and writes are separate. No ports are published. Cache, query history, statistics history and scheduled updates are off. Both servers use the same test account, blocking mode, timeout and upstream.
- [Generated](inputs.py) lists A and B have two million disjoint `||domain.test^` rules each, totalling 43,999,995 and 43,999,998 bytes respectively. Each resolver starts with one permanent custom block and no subscriptions. After a warm-up under DNS load, install A via `/control/filtering/add_url`, refresh with identical A, replace with B, then serve only the first 21,999,997 bytes of A before closing the connection. The last response still declares the full length. All transfers use HTTP 200, including the identical refresh. AGH receives `force: true` on manual refreshes. Adwardo uses its opt-in compatibility API.
- Send 400 UDP A questions per second on a fixed schedule, independent of responses. Each eight-question cycle includes two permanent blocks, two always-forwarded queries, and the first and last rule from each revision. Check the ID, question, response code and answer. A block returns NXDOMAIN and a forward returns the controlled address. A one-second deadline counts missing replies. During a generation change each affected name may return its old answer until the first new answer, then must keep the new answer. An unchanged or failed refresh must serve the same generation throughout.
- Sample every 5 ms plus collection time. The observation windows start at API submission and last 12 seconds for install and replacement or 5 seconds for identical and rejected updates. Extend them if needed to leave at least three seconds after both the API response and observed DNS switch. The final second must include correct answers for every probe. Traffic continues during the one-second drain between windows. The benchmark excludes process startup, input generation and the gaps between observation windows.

## Reading the results

We excluded exploratory runs from the results. An early six-second installation window ended before all AGH answers changed, so the driver now waits for the switch. A 1 GiB trial reached its memory limit during replacement, so we used 2 GiB for comparison. No 2 GiB run reached its limit or used swap.

The tables show medians of three independent runs per combination unless stated otherwise. The [full results](updates-arm64.jsonl) include each run. RSS, container memory, cache and tmpfs each have their own before, sampled maximum and final reading. Maxima may occur at different times.

- Process RSS uses Linux [VmRSS](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html), an approximate resident-memory counter. Container readings use [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) `memory.current`, which also covers charged cache and kernel memory. Cache uses `file − shmem`. The `shmem` counter includes tmpfs and any other shared memory. These numbers overlap with RSS. Adding them would double count. The raw `rss_hwm` and `container_hwm` fields are lifetime high-water marks. Sampling can miss brief peaks.
- CPU is the resolver cgroup's `usage_usec` delta over the entire observation window, including DNS traffic. Write and cancellation columns use [Linux process I/O counters](https://www.kernel.org/doc/html/latest/filesystems/proc.html) `write_bytes` and `cancelled_write_bytes`. Removing a dirty temporary file can cancel pending writeback. Neither counter measures physical flash wear.
- API time ends at the HTTP response. DNS switch time ends once every affected probe has returned its new answer. Each name is queried every 20 ms, so the precise switch can occur earlier. The raw `during` statistics span the operation up to the later of those two times. The `dns` statistics span the full observation window. Latency uses actual send to receipt for correct replies, with nearest-rank percentiles. Successful QPS uses the same window as the sent questions.
