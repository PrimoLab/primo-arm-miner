# Dev fee

Back to the [README](../README.md).

The miner includes a small development fee, taken as one 60-second time
slice per cycle of mining on the developer's pool/wallet for the active
algorithm:

- **Verus: 2%** (60s per 50 minutes) — reflecting the work in the Verus path
  (on VerusHash 2.2 it measured ~10%+ faster than the ccminer ARM builds it
  replaces)
- **RandomX / Scrypt / SHA256d: 1%** (60s per 100 minutes)

The first slice lands at a random point between 60 seconds in and the end of
the first cycle (re-drawn
every start, so the fee can't be skipped with scheduled restarts); very
short sessions usually pay nothing. If the dev targets are unreachable,
every connection attempt is bounded by the 60-second slice and mining then
returns to your pool — a failing fee target never takes longer than the
slice itself (plus the reconnect to your pool that every slice has).
One caveat for RandomX on a non-Monero rx/0 chain (e.g. Zephyr): the dev
pool mines Monero, so each fee slice re-keys the shared dataset on entry
and again on return (~14 s each in fast mode) — a real-world overhead the
1% figure doesn't capture on those chains. Mining Monero itself has no
such cost (same seed, no re-key).

**Routing and privacy.** Each fee slice first connects to PrimoLab's
aggregating stratum proxy at `fee.primolab.dev` (source:
[primo-miner-proxy](https://gitlab.com/PrimoLab/primo-miner-proxy)), which
lets the pool/wallet/coin be changed server-side without a new miner
release and lets many miners' short slices share one persistent pool
session (this is what makes the scrypt fee viable at all). If the proxy is
unreachable the slice falls back to a direct pool+wallet compiled into the
binary, and if that also fails the rest of the slice is skipped — the
fallback attempt stays inside the slice's 60 seconds. The proxy login is a
non-identifying `<version>-<platform>` tag (e.g. `1.1.1-cli`, `1.1.1-apk`) —
**never your wallet or a user identifier**; the proxy substitutes the real
dev wallet on its side. That tag gives us anonymous version-distribution
telemetry; the proxy masks connecting IPs to a network prefix in its logs
and stats, and links no address to any wallet. Set `PRIMO_DNS_FALLBACK=0`
to disable the miner's public-resolver DNS fallback if you prefer; the fee
still works via your platform resolver.

Implemented in `src/dev_fee.cpp`; the fee and the donations below are the
project's only funding, and forks are of course free to change it (GPL).
