# Primo ARM Miner

A minimal, ARM-native multi-algorithm CPU miner for ARM boards, Termux and Android, with a
ccminer-compatible command line and config. Verus (VerusHash 2.3 and 2.2), Monero (RandomX),
scrypt (Litecoin, Dogecoin) and SHA256d (Bitcoin).

- **Website, guides and downloads: <https://primolab.dev>**
- **Source and releases:** [GitLab](https://gitlab.com/PrimoLab/primo-arm-miner) ·
  [GitHub](https://github.com/PrimoLab/primo-arm-miner). Canonical downloads are on
  [primolab.dev/dl](https://primolab.dev/dl/); the forge releases carry the same files.

## Install

Linux arm64 or Termux:

```bash
curl -fsSL https://primolab.dev/install.sh | sh
```

The installer downloads the binary for your platform, verifies its SHA-256 and installs the two
runtime libraries (libcurl, libjansson). On Android you can also use the app:
[APK guide](https://primolab.dev/guides-android-apk-setup.html). Manual install, Termux and
Alpine notes: [docs/USAGE.md](docs/USAGE.md#installing).

Needs a 64-bit ARM CPU (ARMv8 or later). Verus needs the AES and PMULL instructions, which nearly
every 64-bit ARM chip of the last decade has.

## Quick start

```bash
# Verus
primo-arm-miner -a verus -o stratum+tcp://pool.verus.io:9998 -u YOUR_VRSC_ADDRESS.worker -p x

# Monero (RandomX)
primo-arm-miner -a randomx -o stratum+tcp://pool.supportxmr.com:3333 -u YOUR_XMR_ADDRESS -p x

# Offline benchmark (Verus by default; -a scrypt / sha256d / randomx)
primo-arm-miner --benchmark
```

Or put the same settings in a `config.json` next to the binary and start it without arguments:

```json
{ "algo": "verus", "url": "stratum+tcp://pool.verus.io:9998", "user": "YOUR_VRSC_ADDRESS.worker", "pass": "x" }
```

Existing ccminer command lines and config files work as they are. All options, multi-pool
failover and TLS pools: [docs/USAGE.md](docs/USAGE.md), [CONFIG_JSON.md](CONFIG_JSON.md),
[CONFIG_EXAMPLES.md](CONFIG_EXAMPLES.md).

## Hashrates

Whole device, every core mining, sustained (v1.1.1 benchmark, 2026-11-24):

| Device | Verus | SHA256d | scrypt | RandomX |
| --- | --- | --- | --- | --- |
| RK3588 board (4x A76 + 4x A55) | 6.36 MH/s | 103.5 MH/s | 28.9 kH/s | 751 H/s |
| Galaxy S9+ (Exynos 9810) | 4.43 MH/s | 87.1 MH/s | 20.7 kH/s | 680 H/s¹ |
| Galaxy S9 (Snapdragon 845) | 4.28 MH/s | ~64 MH/s | 15.2 kH/s | – |
| Galaxy S8 (Exynos 8895) | 4.20 MH/s | 78.0 MH/s | 19.2 kH/s | – |
| Galaxy S10+ (Exynos 9820) | 4.19 MH/s | 70.5 MH/s | 17.3 kH/s | ~665 H/s |
| Galaxy A21s (Exynos 850, 8x A55) | 4.09 MH/s | 64.3 MH/s | 13.9 kH/s | 79 H/s (light mode) |

Verus figures are VerusHash 2.3. On 2.2 the same devices do 17-22% more (RK3588 8.12 MH/s,
S9+ 5.38 MH/s); the miner follows the pool. RandomX needs ~2.6 GB of free memory for fast mode;
with less it runs light mode, about 5x slower. ¹ On 6 GB phones it may start in light mode (S9+
170 H/s); on the command line `PRIMO_RANDOMX_LIGHT=0` forces fast mode. Single-core rates, methods and the Android throttling
notes: [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Features

- **ARM-native:** NEON, PMULL, AES and SHA2 instructions and hand-written AArch64 assembly on the
  hot paths, with no x86 emulation layer.
- **Tuned per core:** big.LITTLE topology is detected at startup and each thread runs the code
  path measured fastest on its core type.
- **Self-verifying:** at every start each algorithm checks its fast code against known answers or
  a reference implementation and refuses to mine on a mismatch; every Verus share is re-checked
  with an exact hash before it is sent.
- **Stratum:** Verus, Monero and standard dialects, multi-pool failover, TLS (`stratum+ssl://`).
- **Small:** one ~745 KB binary and two runtime libraries.

## Dev fee

The miner mines for the developer for one 60-second slice per cycle: **2% on Verus, 1% on the
other algorithms**. The slice goes through PrimoLab's fee proxy, which never sees your wallet.
Details: [docs/DEV_FEE.md](docs/DEV_FEE.md).

## Documentation

| | |
| --- | --- |
| [docs/USAGE.md](docs/USAGE.md) | install, command line, config files, all options |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | full measurements, RandomX memory modes, Android throttling |
| [docs/BUILDING.md](docs/BUILDING.md) | building from source, toolchains, build profiles |
| [docs/DEV_FEE.md](docs/DEV_FEE.md) | how the dev fee works |
| [docs/INTERNALS.md](docs/INTERNALS.md) | threads, locks, stratum, self-tests (for contributors) |
| [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md) | downloads, releases and how to verify them |
| [primolab.dev guides](https://primolab.dev/guides) | per-coin setup, Termux, Android app |

## Disclaimer

This software is provided **as-is, without warranty of any kind**, and you run it **entirely at
your own risk**. Mining keeps the CPU at full load: it makes devices **hot**, draws a lot of
**power** and speeds up **battery wear** on phones. Watch temperatures, keep devices cooled and
plugged in, and stop if one gets too hot to touch. You are responsible for following local rules,
your electricity arrangements and your pool's terms. Double-check wallet addresses: shares mined
to a mistyped address are lost.

## Donations

Donations go toward ARMv9 test hardware, so future work can tune the next generation of ARM cores
on real silicon:

- **VRSC**: `RDArJkrPSKPhX8zwUJHLu2SJWrL4GwCgKz`
- **XMR**: `42oukEEbeW8ippUDnUrexGS53QZ5gi28ELofq8KPgEoya1yghHACvNwbr9fJHGQWJUPz16cyJeFXcEexLuy7pBcdBzrzxvZ`
- **LTC**: `ltc1qguj48xprktyeqm4dqrje5cr7f8g76e0mvrdjh6`
- **BTC**: `15nR6PuUkjTyjv9dnkYd2GbjbgiMxs4dLi`

## Credits

Primo ARM Miner is written and maintained by PrimoLab ([primolab.dev](https://primolab.dev)).

**History:** PrimoLab wrote the ARM-native implementation and its optimizations. The VerusHash
core began as a translation of the Verus code in the ccminer ARM branch by Monkins1010 (via the
oink70 fork) -- VerusCoin's CLHash and Haraka, Apache-2.0/MIT -- into native NEON, PMULL, AES
and assembly; no SSE-emulation code remains. The project's first control-plane code came from
ccminer and Mixed-Nuts' portable ccminer for ARM, and cpuminer-opt was the reading reference for
SHA256d and scrypt. In 1.1.1 the regions the audits identified as inherited GPL implementation
code were re-implemented from written specifications; the permissive translation ancestry
described above remains, with its notices. Thanks to all of them. Details: [`PROVENANCE.md`](PROVENANCE.md).

**Upstream algorithm code**, kept under its own licences (full notices in [`NOTICE`](NOTICE)):
VerusHash and its CLHash variant (Michael Toutonghi and the Verus Developers; CLHash by Daniel
Lemire and Owen Kaser), Haraka v2 (kste), scrypt (Colin Percival), the ARMv8 SHA-256 intrinsics
(Jeffrey Walton), and RandomX (tevador and the Monero Project).

## License

- Primo ARM Miner by PrimoLab ([primolab.dev](https://primolab.dev)), Copyright (C) 2026 PrimoLab.
- Distributed under `GPL-3.0-or-later`; see [`LICENSE`](LICENSE). Additional terms for PrimoLab
  material are stated in [`NOTICE`](NOTICE) (GPLv3 section 7): preserve the specified attribution,
  reasonably identify modified versions as changed, and observe the reservation of trademark
  rights. Third-party material keeps its own licences and notices.
- Known file and subsystem ancestry: [`PROVENANCE.md`](PROVENANCE.md).
