# Using Primo ARM Miner

Back to the [README](../README.md).

## Installing

```bash
curl -fsSL https://primolab.dev/install.sh | sh
```

Downloads the prebuilt binary for your platform (arm64 SBC or Android/Termux),
verifies its SHA-256, installs runtime libraries, and prints a mining
quickstart. Verus needs the ARMv8 AES and PMULL crypto instructions, which
nearly every 64-bit ARM SoC of the last decade has; scrypt and SHA256d use
the SHA2 instructions when present and fall back to software SHA-256 on
cores without them (e.g. the Raspberry Pi 4).

### Runtime packages

The binary links two shared libraries: **libcurl** and **libjansson**. The
installer pulls them in automatically; if you grab the binary manually, or the
auto-install fails (the miner then exits with a missing-library error), install
them yourself:

```bash
# Debian / Ubuntu / Armbian / Raspberry Pi OS (arm64)
sudo apt-get install -y libcurl4 libjansson4

# Termux (Android)
pkg install libcurl libjansson

# Fedora / RHEL
sudo dnf install libcurl jansson
```

> **Alpine / musl:** the prebuilt Linux binary is glibc-linked and does not
> run on musl; build from source there instead (see [BUILDING.md](BUILDING.md)).

> **Termux note:** if launching fails with `CANNOT LINK EXECUTABLE ...
> libcurl.so`, your Termux packages are out of sync (libcurl newer than its
> ngtcp2 dependency). Run `pkg update && pkg upgrade -y` and retry.

> **DNS fallback:** if the system resolver can't resolve a pool hostname
> (some public resolvers block mining pools; Android app sandboxes block
> DNS for native subprocesses), the miner retries with a built-in resolver
> that queries Cloudflare (1.1.1.1) / Google (8.8.8.8) directly. It tries
> every address the pool's DNS publishes (IPv6 only when there is no
> IPv4), only runs after the system resolver fails, and the whole attempt
> is capped at ~10 seconds; set `PRIMO_DNS_FALLBACK=0` to disable it.

## Command Line (ccminer-compatible)

```bash
# Basic mining
./primo-arm-miner -a verus -o stratum+tcp://pool.verus.io:9998 -u WALLET.worker

# With all options
./primo-arm-miner \
  -a verus \
  -o stratum+tcp://pool.verus.io:9998 \
  -u RWallet123.worker \
  -p x \
  -t 8

# Mine Monero (RandomX; aliases: randomx / rx / rx/0 / xmr / monero)
./primo-arm-miner -a randomx -o stratum+tcp://pool.supportxmr.com:3333 -u XMR_WALLET -p x

# TLS pools: use stratum+ssl:// (stratum+tcps:// also accepted). Requires a
# TLS-enabled libcurl (any stock distro libcurl qualifies); certificates are
# not verified, matching common miner behavior — pool certs are self-signed.
./primo-arm-miner -a randomx -o stratum+ssl://pool.supportxmr.com:443 -u XMR_WALLET -p x

# Benchmark mode (offline, synthetic work; Verus by default, as VerusHash 2.3)
./primo-arm-miner --benchmark -t 4
./primo-arm-miner -a scrypt --benchmark -t 4
./primo-arm-miner -a sha256d --benchmark -t 4
```

## JSON Config File (ccminer-compatible)

```bash
# Auto-load local ./config.json when present
./primo-arm-miner

# Or load an explicit config path
./primo-arm-miner -c config.json
```

**config.json:**
```json
{
  "algo": "verus",
  "url": "stratum+tcp://pool.verus.io:9998",
  "user": "RWallet123.worker",
  "pass": "x",
  "threads": 8,
  "api-bind": "127.0.0.1:4068",
  "quiet": false,
  "debug": false
}
```

Explicit CLI flags override values from the config file. That lets `config.json` act as a default profile while still allowing one-off overrides such as `-t 2` or `-a sha256d`. When `pools[]` is present, `-o/--url` switches the run into single-pool mode and ignores the configured pool array for that invocation.

See [`CONFIG_EXAMPLES.md`](../CONFIG_EXAMPLES.md) for quick copy-paste examples and [`CONFIG_JSON.md`](../CONFIG_JSON.md) for the full `config.json` reference, including `api-bind`, multi-pool keys, and precedence rules.

## Multi-Pool Config (ccminer pools.json compatible)

```json
{
  "user": "wallet.worker",
  "pass": "x",
  "pools": [
    {
      "name": "Primary",
      "url": "stratum+tcp://pool1.verus.io:9998",
      "timeout": 180,
      "disabled": 0
    },
    {
      "name": "Backup",
      "url": "stratum+tcp://pool2.verus.io:9998",
      "timeout": 180,
      "disabled": 0
    }
  ],
  "threads": 8
}
```

Top-level `user` and `pass` act as defaults for every pool entry. The miner skips `disabled` pools for startup and failover, and a pool-local `timeout` overrides the global `timeout` only for that pool.
CLI `-u`, `-p`, `-O`, and `-T` still apply as global overrides in multi-pool mode. CLI `-o` also remains valid: it switches that invocation into single-pool mode and ignores the configured `pools[]` array.

## ccminer compatibility

This miner is intended to accept the same common config files and command-line arguments used by ccminer:

```bash
# Use your existing ccminer config
./primo-arm-miner -c /path/to/ccminer.conf

# Or just replace the binary and rely on local ./config.json
cp primo-arm-miner ccminer
```

## All options

**Mining:**
- `-a, --algo` - Algorithm (`verus`, `randomx`, `scrypt`, `sha256d`)
- `-o, --url` - Pool URL
- `-u, --user` - Wallet + worker
- `-p, --pass` - Password
- `-O, --userpass` - User:pass format
- `-t, --threads` - Thread count (up to 256; default: one per CPU, or one per selected CPU)
- `-c, --config` - Config file
- `--cpu-list` - CPUs to mine on, `taskset -c` style (`1-7`, `0,2,4-6`)
- `--cpu-affinity` - The same as a mask (`0xfe`; `-1`/`all` = every CPU)
- `--cpu-priority` - Mining thread priority, 0 (lowest, nice 15) to 5 (highest); unchanged when not given

**Network:**
- `-r, --retries` - Retry count
- `-R, --retry-pause` - Retry delay
- `-T, --timeout` - Network timeout in seconds (default 300; a connect attempt gives up after at most 30)

Startup uses the same retry policy as steady-state reconnects. With `-r -1`, the miner keeps retrying until interrupted.

**Display:**
- `-D, --debug` - Debug output
- `-P, --protocol-dump` - Protocol dump without requiring `-D`
- `-q, --quiet` - Quiet mode
- `-N, --statsavg` - Stats window

**Misc:**
- `--nicehash` - RandomX: the pool owns the nonce's top byte, so the miner
  scans only the low 24 bits. Auto-enabled when the pool advertises the
  `nicehash` extension at login (NiceHash, xmrig-proxy, and mining-proxy
  setups generally) — pass it only if your pool assigns nonce slices without
  advertising them. On a RandomX pool that does not need it, it only shrinks
  the scan space (other algorithms ignore it).
- `--benchmark` - Offline synthetic benchmark mode for all supported algorithms
- `-b, --api-bind` - API endpoint
- `-V, --version` - Version
- `-h, --help` - Help

## Features in detail

- **Pure ARM-native, no x86 compatibility layer** — Verus, scrypt, and SHA256d run on ARM intrinsics and AArch64 assembly, with no SSE emulation; upstream ancestry is documented in [`PROVENANCE.md`](../PROVENANCE.md)
- **Hardware crypto extensions** — ARMv8 PMULL, AES, and SHA2 instructions on the hot paths
- **Per-core runtime optimization** — big.LITTLE topology detected at startup; interleaved CLHash, fused-dispatch CLHash, and SoA scrypt kernels enabled per thread where they win
- **Hotplug-resilient core pinning** — pins are chosen from the platform-allowed cpuset and reconciled continuously; threads adopt cores that Android parks/wakes at runtime instead of losing their pins
- **RandomX (Monero)** — vendored reference library (tevador/RandomX, BSD-3) with the aarch64 JIT; fast mode (~2.1 GiB dataset) with automatic light-mode fallback (256 MiB) on low-RAM devices. Other rx/0 chains work too, including extended-header forks — Zephyr (ZEPH) is live-validated (`-a randomx` pointed at a ZEPH pool with a ZEPH wallet)
- **ccminer-compatible control surface** — same CLI flags, JSON config format, and monitoring API
- **Full stratum support** — Verus/equihash, Monero (RandomX), and standard (scrypt/SHA256d) dialects, multi-pool failover, TLS (`stratum+ssl://`) — the CLI builds use the system libcurl with no extra TLS library linked; the APK carries a static mbedTLS libcurl
- **Self-verifying** — every algorithm checks its optimized kernels (including the hand-written assembly) against known answers or a reference implementation at startup and refuses to mine on a mismatch; for Verus that is a known-answer test of every compiled CLHash variant. The Verus interleaved/fused paths can also be cross-checked under load at runtime with `VERUS_X2_SELFTEST=1`
- **Tiny footprint** — a single ~745 KB binary (~497 KB built with `PRIMO_RANDOMX=0`), two runtime libraries (libcurl, libjansson)

## Validation

- Startup self-tests on every launch (see *Self-verifying* above). Every
  release is also checked by the project's full test suite, which re-hashes
  submitted shares with independent implementations and checks VerusHash
  against VerusCoin's own code.
- Live share acceptance verified on pool.verus.io (Verus, 100% over 350+
  shares), supportxmr and MoneroOcean (RandomX), litecoinpool.org (scrypt),
  and public-pool.io (SHA256d).
