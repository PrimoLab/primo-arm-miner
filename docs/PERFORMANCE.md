# Performance

Back to the [README](../README.md).

## Whole device

Primo ARM Miner 1.1.1, measured 2026-11-24 with the offline benchmark (`--benchmark`), every core
mining. Phones: plugged in, under a sustained clock limit, three 5-minute runs after a warm-up run,
median shown; boards: 4-minute runs, the last 30 seconds shown. These are sustained figures from a
warm device, not a cold first minute.

| Device | Cores | Verus 2.3 | Verus 2.2 | SHA256d | scrypt | RandomX |
| --- | --- | --- | --- | --- | --- | --- |
| RK3588 board | 4x Cortex-A76 + 4x A55 | 6.36 MH/s | 8.12 MH/s | 103.5 MH/s | 28.9 kH/s | 751 H/s |
| Galaxy S9+ (Exynos 9810) | 4x Mongoose M3 + 4x A55 | 4.43 MH/s | 5.38 MH/s | 87.1 MH/s | 20.7 kH/s | 680 H/s (fast mode)¹ |
| Galaxy S9 (Snapdragon 845) | 4x Kryo 385 Gold + 4x Silver | 4.28 MH/s | 5.43 MH/s | ~64 MH/s | 15.2 kH/s | – |
| Galaxy S8 (Exynos 8895) | 4x Mongoose M2 + 4x A53 | 4.20 MH/s | 5.19 MH/s | 78.0 MH/s | 19.2 kH/s | – |
| Galaxy S10+ (Exynos 9820) | 2x Mongoose M4 + 2x A75 + 4x A55 | 4.19 MH/s | 5.15 MH/s | 70.5 MH/s | 17.3 kH/s | ~665 H/s |
| Galaxy A21s (Exynos 850) | 8x Cortex-A55 | 4.09 MH/s | 4.99 MH/s | 64.3 MH/s | 13.9 kH/s | 79 H/s (light mode) |

- **Verus 2.3 vs 2.2:** VerusHash 2.3 does more work per hash, so every device mines 17-22% fewer
  hashes on it (S9+ -17.6%, A21s -18.0%, S10+ -18.8%, S8 -19.2%, S9 Snapdragon -21.6%, RK3588
  -21.7%). This is the algorithm itself: every miner slows down the same way. The miner picks the
  version per job from what the pool sends.
- **SHA256d** is the scan rate. On a real pool a thread that runs out of nonces rolls the block
  time and keeps scanning instead of waiting for the next job.
- **RandomX** on the phones was measured mining live on a pool (the bench mines Monero only against
  a real pool), the other columns with the offline benchmark. The S10+ (8 GB) runs fast mode; the
  A21s (~1 GB free) runs light mode. Not measured on the S9 and S8.
- ¹ The S9+ has 6 GB, but on a busy phone Android reports only ~2.4 GB free at start, just short of
  fast mode's ~2.6 GB, so the miner may start in light mode (170 H/s). Android frees the memory once
  asked: on the command line (Linux, Termux) start the miner with `PRIMO_RANDOMX_LIGHT=0` to force
  fast mode (680 H/s measured, stable over five 5-minute runs).
- The RK3588 RandomX figure is fast mode without huge pages (~11% more with them, see below).
- The Snapdragon 845 switches cores off and on under load, so its SHA256d runs spread by about
  ±5%; the S10+ ran at about 84 °C and its clocks came down, which its figures include.

## Single core (RK3588)

| Core | Verus 2.3 | Verus 2.2 | SHA256d | scrypt | RandomX |
| --- | --- | --- | --- | --- | --- |
| Cortex-A76 @ 2.35 GHz | 1.19 MH/s | 1.52 MH/s | 18.6 MH/s | 5.53 kH/s | 220 H/s |
| Cortex-A55 @ 1.8 GHz | 483 kH/s | 595 kH/s | 8.27 MH/s | 2.04 kH/s | – |

Each thread runs the code path measured fastest on its core type (two-nonce interleaved and fused
CLHash on big cores, a single-chain path on in-order cores, 4/5-lane scrypt on big cores); the miner
picks them at startup from the CPU's ID.

Numbers vary with cooling, the clock governor and the mix of cores. Do not compare a benchmark figure
with a pool's reported hashrate: pools estimate from the shares they receive.

## RandomX memory modes

Fast mode needs about 2.5 GiB of free memory; with less, the miner uses light mode (~5x slower).
Force light mode with `PRIMO_RANDOMX_LIGHT=1`, or fast mode regardless of the check with
`PRIMO_RANDOMX_LIGHT=0`. Where the system refuses writable+executable memory the miner runs the JIT
in its W^X (secure) mode, and the interpreter where executable memory is refused altogether.
RandomX is bound by memory latency, so LITTLE cores add far less than on the other algorithms
(~7% on the RK3588), and it runs the device notably hotter. On Linux boards, 2 MiB huge pages are
~11% faster: `sysctl vm.nr_hugepages=1200` (the miner logs a hint when they are missing).

## Android

On an unrooted Android phone, mining with the screen off or the app in the background runs about
8% slower: Android caps the big cores' frequency (measured on a Snapdragon 845; the LITTLE cores
are untouched).

> **Getting full speed from the big cores.** Android throttles apps that are not the *focused*
> foreground app, in two distinct ways:
>
> 1. **Withheld cores (cpuset).** Backgrounded or with the screen off, the OS
>    removes one or more cores from the app's `top-app` cpuset; the miner logs
>    `Platform allows this process only N of M CPUs`. With more threads than
>    allowed cores the extras share a core (`only N core(s) available; sharing
>    CPU X with thread Y`) and show up at half rate.
> 2. **Capped frequency (uclamp).** Even when every core is granted, a
>    non-foreground process can be held at a low CPU frequency, so a big core
>    delivers little-core hashrate. The miner detects this and logs `CPU n
>    (Cortex-Xn) only A/B MHz under sustained load — big cores appear
>    frequency-capped`.
>
> Both are OS policy the miner cannot override. The reliable fix is to keep the
> Termux app (or the APK) open on screen. An **`adb shell`** session runs in its
> own cgroup and usually keeps all cores with the screen off; an SSH session
> into Termux does *not* — Termux's `sshd` inherits the Termux app's cgroup, so
> it is throttled whenever Termux is in the background. Check
> `Cpus_allowed_list` in `/proc/<pid>/status` rather than assuming. A withheld
> core is re-adopted automatically (~20 s) once it returns.
>
> **MediaTek SoCs** additionally hotplug the big-core cluster *offline* under
> sustained thermal load (the kernel uses CPU hotplug as a cooling device), so
> the online-core set flaps in the log. This is firmware thermal management and
> needs root to disable — improve cooling or accept the reduced sustained rate.
