# Config JSON Reference

This document describes the supported `config.json` format for `primo-arm-miner`.

For shorter copy-paste examples, see [`CONFIG_EXAMPLES.md`](CONFIG_EXAMPLES.md).

## Loading Rules

- If you run `./primo-arm-miner` and `./config.json` exists, it is loaded automatically.
- You can load a different file with `./primo-arm-miner -c /path/to/file.json`.
- Explicit CLI flags override values from the config file.
- Top-level settings act as defaults. Pool-local settings override those defaults where supported.

## Top-Level Keys

| Key | Type | Meaning |
| --- | --- | --- |
| `algo` | string | Mining algorithm: `verus`, `randomx`, `scrypt`, or `sha256d`. `randomx` covers Monero and other rx/0 chains — extended-header forks like Zephyr work with the coin's own pool + wallet; aliases `rx`, `rx/0`, `xmr`, `monero`. Aliases `ltc`, `litecoin` for scrypt; `sha256`, `btc`, `bitcoin` for sha256d. RandomX fast mode needs ~2.5 GiB free RAM; falls back to a ~5x-slower light mode when it doesn't fit. |
| `api-bind` | string or integer | API bind address (IPv4). Accepts `IP:PORT`, `IP`, or just a port number; default `127.0.0.1:4068`, port `0` turns the API off. A busy default port moves up to the next free one; an explicitly requested port that cannot be bound stops the miner. |
| `benchmark` | boolean | Run offline benchmark mode instead of pool mining. |
| `cpu-affinity` | string or integer | CPU affinity mask. Accepts `-1`/`all`, a decimal mask (CPUs 0-63), or a hex mask of any width such as `0xf0` (up to CPU 511). |
| `cpu-list` | string | CPUs to mine on, `taskset -c` style: `"1-7"`, `"0,2,4-6"`. Same effect as `cpu-affinity`; if both are in the config file, `cpu-list` wins (on the command line, the later of `--cpu-list` / `--cpu-affinity` wins). |
| `cpu-priority` | integer | Mining thread priority from `0` (lowest, nice 15) to `5` (highest); unchanged when absent. |
| `debug` | boolean | Enable debug logging. |
| `nicehash` | boolean | RandomX only: the pool owns the nonce's top byte, so the miner scans just the low 24 bits. Auto-enabled when the pool advertises the `nicehash` extension at login (NiceHash, xmrig-proxy, mining proxies generally), so set this only if your pool assigns nonce slices without advertising them. |
| `pass` | string | Worker password. Also used as the default pool password when `pools[]` entries omit `pass`. |
| `protocol-dump` | boolean | Log raw stratum protocol messages. |
| `quiet` | boolean | Reduce normal log output. |
| `retries` | integer | Retry limit. `-1` (the default) means retry forever. |
| `retry-pause` | integer | Seconds to wait before reconnect attempts (default 30, minimum 1). |
| `statsavg` | integer | Stats averaging window in seconds (default 30, minimum 1). |
| `threads` | integer | Number of mining threads, 1-256. Default: one per CPU, or one per selected CPU with `cpu-list` / `cpu-affinity`. |
| `timeout` | integer | Global network timeout in seconds. Also used as the default timeout for pools that do not set their own `timeout`. A connect attempt gives up after at most 30 seconds whatever this is set to, so a pool that does not answer is failed over quickly. |
| `url` | string | Single-pool stratum URL. |
| `user` | string | Wallet or username. Also used as the default pool user when `pools[]` entries omit `user`. |
| `userpass` | string | Alternative combined `user:pass` form. |
| `pools` | array | Multi-pool configuration array. |

## Pool Keys

Each entry in `pools` is an object. Supported keys:

| Key | Type | Meaning |
| --- | --- | --- |
| `name` | string | Friendly pool label used by the API and logs. |
| `url` | string | Pool stratum URL. Required for the pool entry to be usable. `stratum+tcp://` is plain TCP; `stratum+ssl://` (or `stratum+tcps://`) enables TLS. |
| `user` | string | Pool-specific username or wallet. Overrides top-level `user`. |
| `pass` | string | Pool-specific password. Overrides top-level `pass`. |
| `timeout` | integer | Pool-specific network timeout in seconds. Overrides top-level `timeout`; `0` (or omitting the key) means "use the global timeout". |
| `disabled` | boolean or integer | If truthy, the pool is skipped for startup and failover. |
| `resolve` | array of strings | IP addresses to use for the URL's host instead of a DNS lookup (IPv4 or IPv6 literals; other entries are ignored with a warning). The host name stays in the URL (TLS SNI, labels); a `client.reconnect` target resolves normally. The Android app fills it from the device's resolver. |

## Behavior Notes

- If both `url` and `pools` are present, the `pools` array is used as the configured pool set.
- Startup selects the first configured pool that is not disabled.
- Failover skips disabled pools.
- If a pool entry omits `user` or `pass`, the top-level `user` and `pass` are inherited.
- If a pool entry sets `user` or `pass` to `""`, that explicit empty string suppresses top-level inheritance for that field.
- Pool entries with a missing or empty `url` are ignored. A non-empty `url` that is malformed (no `stratum+tcp://`-style scheme) stops the miner at startup with an error naming the pool, even when other pools are valid.
- `-u`, `-p`, `-O`, and `-T` remain valid CLI-wide overrides when `pools[]` is used.
- `-o` / `--url` overrides a configured `pools[]` array by switching that invocation into single-pool mode.
- On this project’s common 8-core big.LITTLE layout, CPUs `0-3` are typically LITTLE and `4-7` are big, so:
  - `cpu-affinity: -1` or `all` means all CPUs
  - `cpu-affinity: 15` or `0x0f` means CPUs `0-3`
  - `cpu-affinity: 240` or `0xf0` means CPUs `4-7` (the same as `cpu-list: "4-7"`)
- Without `threads`, a selection starts one thread per selected CPU. If you set `threads` higher than the number of selected CPUs, threads share cores and performance usually drops.

## Single-Pool Example

```json
{
  "algo": "verus",
  "url": "stratum+tcp://pool.verus.io:9998",
  "user": "RWallet123.worker",
  "pass": "x",
  "threads": 8,
  "api-bind": "127.0.0.1:4068",
  "retry-pause": 10
}
```

## Multi-Pool Example

```json
{
  "algo": "verus",
  "user": "RWallet123.worker",
  "pass": "x",
  "threads": 8,
  "api-bind": "127.0.0.1:4068",
  "timeout": 180,
  "pools": [
    {
      "name": "Primary",
      "url": "stratum+tcp://pool.verus.io:9998",
      "disabled": 0
    },
    {
      "name": "Backup",
      "url": "stratum+tcp://usse.vipor.net:5040",
      "timeout": 120,
      "disabled": 0
    }
  ]
}
```

## CLI-Only Options

These are meaningful on the command line but should not be placed in `config.json`:

- `config`
- `help`
- `version`
