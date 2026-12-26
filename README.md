# Balanced FORS

This experiment adds occupancy tracking and contiguous index shards to the
leanSPHINCS signer. The wire format and verifier stay unchanged. Python uses
the standard library and the [pinned upstream module](https://github.com/ethereum/lean-sphincs/blob/b8baf1bfaf5037632236cad4cb3479dfc36985fb/evm/sphincs.py).
Rust uses the standard library with an empty dependency list.

See [`docs/security-note.md`](docs/security-note.md) for the ROM/RPM security
reduction sketch, crash-degradation table (`0–3` full benign volatile-RAM
wipes), untrusted-bitmap / `i_max` tripwire analysis, and explicit non-goals.

See [`proof/DSPR_2019_LEAN_INTEGRATION.md`](proof/DSPR_2019_LEAN_INTEGRATION.md)
for the formal link to the Lean-proved 2019 `SM-DSPR`/`DM-DSPR` theorem from
`anthropics/crypto-notes` (`000011-bitcoin-upgrade`, Appendix H), eliminating
the `17.04`-bit (`STANDARD`) and `22.04`-bit (`AUTOMATED`) naive multi-target
quantum union-bound losses while isolating how `Balanced-FORS`'s bounded-load
cap (`max_load <= r_cap`) strengthens the orthogonal FORS subset-resilience
(`cover`) term.

## Reproduce

Run from the repository root with Python 3.11 or later and Rust with Cargo.
The Rust permutation test invokes `python3` to check the original signature
bytes with the pinned upstream verifier.

```sh
(
  cd rust
  cargo test --release --offline
  cargo clippy --all-targets --offline -- -D warnings
  cargo run --release -- --export-vectors ../tests/fixtures/real_vectors.json
  cargo run --release -- --bench
)
python3 -m unittest discover -s tests -v
python3 proof/verify_dspr_bound.py
python3 proof/capacity_sweep.py
python3 -m unittest discover -s proof -v
ruff check --no-cache .
```

Ruff is optional. The Python `tests/` suite checks
the upstream file against SHA-256
`b80cd4b8a990767db7bfa9fcf3c1fdc6f36070d5d39475e4860624407c115fa6`,
verifies all six 6,772-byte Rust signatures with that file, compares digest
indices and rejects single-bit mutations. The fixture uses an all-zero
STANDARD test seed, two unsharded messages and one message per shard with four
replicas. The retry test substitutes the fixture for expensive tree construction
and runs real randomizer selection and verification.

## Signing and state

From `python/`, a caller with an upstream key pair can use

```python
from balanced_fors import BalancedForsSigner

signer = BalancedForsSigner(pk, sk, num_replicas=4, replica_id=0)
result = signer.sign(message)
signature = result.signature
```

Each replica owns a contiguous interval of the active range. Its bitmap uses
local offsets, packed from the low bits of each byte. The fill ratio counts
nonzero slots, including when a second use is allowed. On each attempt
`i ∈ [0, 2^32)`, the signer derives a per-attempt PRF randomizer
`R_i = Keccak256(prf ‖ P ‖ FRAME ‖ m ‖ be32(i))[:20]` (116-byte single-block
input; 2 Keccak-f permutations per attempt including `digest`) until the index
belongs to the shard and has capacity. Because `R_i` hashes `be32(i)` per
attempt instead of stepping `R0 + i` from upstream's 112-byte seed, outputs are
no longer byte-identical to upstream `sign()`, while every signature still
passes the unmodified upstream verifier.

Exact-message hits in the bounded LRU take priority over rotation. A miss at
the threshold raises `RotationRequiredError` in Python. A fresh signature is
verified by default before the bitmap changes. `allocate_slot_only` reserves
a slot and returns the randomizer, global index, attempts and cache-hit flag.
A subsequent sign can complete that reservation while it remains cached.

Use one writer per shard and keep the shard mapping fixed for a key.
This experiment keeps state in memory. An eviction ends retry idempotency.
A restart needs durable occupancy state or a fresh key. Python's
`OccupancyBitmap.from_bytes(data, num_slots, bits_per_slot)` restores only
the packed counters. The reset test simulates separate epochs. Clearing a
bitmap under a live key discards its use history. If `SK` is isolated inside an
HSM/TCB while the bitmap resides on an untrusted host, preserving 160-bit
security requires authenticated, rollback-protected occupancy state tied to the
TCB—an attempt cap `i_max` is a defense-in-depth tripwire only (see
[`docs/security-note.md`](docs/security-note.md#3-honest-limits--non-goals-zero-smoke)).

## Exact capacity sweep

The sweep computes 240 points across the two profiles, classical FORS cover
targets of 128 and 160 bits, caps 1–3, replica counts `1, 2, 4, 8, 16`, and
0–3 complete RAM wipes under the same key. Cap 3 is a model parameter. The
Rust and Python signers accept caps 1 and 2.

For `M` active slots and `R` replicas, each replica stops when its occupied
count reaches `L = floor(9 × (M / R) / 10)`. The maximum per shard is
`(L − 1) × r_cap + 1`. The first `L − 1` slots can reach the cap. The first
signature in the last slot triggers the stop. This is a rotation ceiling and
depends on the order in which slots fill. Each wipe starts a fresh bitmap epoch,
so `w` wipes allow up to `w + 1` times the one-epoch count.

Each cell is the exact numerator of the one-epoch multiplier. The denominator
is the published vanilla budget, **130,687** for `STANDARD` (`M = 2^20`) and
**33,981,680** for `AUTOMATED` (`M = 2^30`). Multiply the numerator by `w + 1`
for the exact ratio after `w` wipes. [Published budgets](docs/security-note.md#1-model--exact-change-vs-ethereumlean-sphincsb8baf1b)

| R | STANDARD cap 1 | STANDARD cap 2 | STANDARD cap 3 | AUTOMATED cap 1 | AUTOMATED cap 2 | AUTOMATED cap 3 |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 943,718 | 1,887,435 | 2,831,152 | 966,367,641 | 1,932,735,281 | 2,899,102,921 |
| 2 | 943,718 | 1,887,434 | 2,831,150 | 966,367,640 | 1,932,735,278 | 2,899,102,916 |
| 4 | 943,716 | 1,887,428 | 2,831,140 | 966,367,640 | 1,932,735,276 | 2,899,102,912 |
| 8 | 943,712 | 1,887,416 | 2,831,120 | 966,367,640 | 1,932,735,272 | 2,899,102,904 |
| 16 | 943,712 | 1,887,408 | 2,831,104 | 966,367,632 | 1,932,735,248 | 2,899,102,864 |

Each wipe can add up to `r_cap` uses to the same slot. The cover check compares
the deterministic ceiling `(M / 2^30) × (((w + 1) × r_cap) / 1024)^17`
with `2^-target` using exact fractions. The table lists every qualifying wipe
count for all five replica counts. These targets apply to the FORS cover term
of the existing reduction. [Cover analysis](docs/security-note.md#lemma-3-tight-covermax-bound)

| Profile | Cover target | Wipes with cap 1 | Wipes with cap 2 | Wipes with cap 3 | Qualifying multiplier range (rounded) |
|---|---:|---|---|---|---:|
| STANDARD | 128 | 0–3 | 0–3 | 0–1 | 7.22×–57.77× |
| STANDARD | 160 | 0–1 | 0 | — | 7.22×–14.44× |
| AUTOMATED | 128 | 0–3 | 0–1 | 0 | 28.44×–113.75× |
| AUTOMATED | 160 | 0 | — | — | 28.44× |

With `R = 1`, cap 1, and no wipes, the exact ratios are
`943,718 / 130,687` (≈7.22×) and `966,367,641 / 33,981,680` (≈28.44×).
Run `python3 proof/capacity_sweep.py --json` for every point's
integer counts, exact fraction, and cover check.

## Verifier permutation invariance

The Rust test verifies a vanilla signature and four Balanced-FORS signatures
that skip the first 1–4 occupied slots for the same key and message. Both Rust
and the pinned upstream Python implementation accept all five original
6,772-byte strings and count exactly **920 Keccak-f[1600] permutations each**
(mean `920.000`, variance `0`). The verifier uses the selected randomizer as the
first 20 bytes of its fixed-size message hash input. Each WOTS+C layer then
executes `40 × 15 − 375 = 225` chain steps because the digits must sum to 375.
The FORS and three hypertree pieces cost `191 + 238 + 238 + 253` permutations.
Randomizer grinding adds signer work only.

## Measurements

The release benchmark runs serially. Each row starts with a fresh set of
replicas and deterministically fills the lowest local slots in each bitmap.
The table reports starting occupancy. Each row times 1,000 distinct messages
distributed round-robin across replicas, with one use per slot. The benchmark
raises the rotation threshold to full capacity so it can sample the high-fill
rows. All replicas together allocate a 128 KiB bitmap for STANDARD or 128 MiB
for AUTOMATED.

In the single-signature table below, `Signing` wall time includes randomizer
search, FORS/WOTS+C tree construction, verification, bitmap update, and cache
insertion. In the 20-row randomizer grinding tables below (`allocate_slot_only`),
wall time and Keccak-256 counts isolate pure randomizer search plus bitmap
lookup/increment (excluding tree construction, verification, and cache
insertion). Key generation and prefill are outside the per-signature timers. The
mean call count comes from an integer counter at the Keccak-256 entry point; it
excludes SHAKE256 and counts a multi-block hash once. Timing varies with machine
load.

### STANDARD key generation and one verified signature

| Operation | µs |
|---|---:|
| Key generation | 167644 |
| Signing | 22419 |

### STANDARD placement histogram

Both runs use the same deterministic stream of Keccak-hashed counters mapped
uniformly into the active slots. Vanilla accepts every draw. Tracked placement
skips occupied slots. This experiment measures placement only. Columns after
the maximum give the number of slots at each use count.

| Mode | Placements | Maximum | 0 | 1 | 2 | 3 | 4 | 5 | 6+ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Vanilla | 130687 | 4 | 925677 | 115407 | 7203 | 282 | 7 | 0 | 0 |
| Tracked | 943718 | 1 | 104858 | 943718 | 0 | 0 | 0 | 0 | 0 |

### Randomizer grinding overhead (`allocate_slot_only`, 1,000 samples/row)

Measures pure randomizer search + bitmap check/increment (excluding FORS/WOTS+C
tree construction, which is `~22,419 µs` on `STANDARD`). Each candidate attempt
evaluates two single-block Keccak-256 calls (`R_i` over 116 B and `digest` over
120 B), doubling pure grinding cost relative to `R0 + i`. `AUTOMATED` (`b = 20`)
allocates a real `128 MiB` packed bitmap across `R` replicas (`128 MiB / R` per
replica) using `Key::for_grinding_bench`.

**`STANDARD` (`b = 10`, `2^20` slots, `128 KiB` bitmap):**

| R | Starting fill | µs / sig (randomizer) | Keccak-256 / sig (randomizer) |
|---:|---:|---:|---:|
| 1 | 0% | 507.026 | 1,944.604 |
| 1 | 50% | 1,066.479 | 4,096.910 |
| 1 | 80% | 2,583.925 | 9,920.078 |
| 1 | 90% | 5,176.936 | 19,770.844 |
| 1 | 95% | 10,845.766 | 41,016.678 |
| 16 | 0% | 8,798.493 | 33,443.582 |
| 16 | 50% | 17,417.984 | 65,310.294 |
| 16 | 80% | 43,739.535 | 165,005.204 |
| 16 | 90% | 85,970.942 | 329,003.688 |
| 16 | 95% | 169,739.552 | 648,324.496 |

**`AUTOMATED` (`b = 20`, `2^30` slots, `128 MiB` bitmap):**

| R | Starting fill | µs / sig (randomizer) | Keccak-256 / sig (randomizer) |
|---:|---:|---:|---:|
| 1 | 0% | 0.776 | 2.000 |
| 1 | 50% | 1.131 | 3.834 |
| 1 | 80% | 3.053 | 10.270 |
| 1 | 90% | 5.936 | 20.328 |
| 1 | 95% | 11.818 | 38.528 |
| 16 | 0% | 9.395 | 32.544 |
| 16 | 50% | 17.497 | 66.638 |
| 16 | 80% | 43.095 | 165.246 |
| 16 | 90% | 86.849 | 319.268 |
| 16 | 95% | 165.135 | 620.218 |

## License and attribution

This repository is licensed under the [MIT License](LICENSE).
`python/upstream_leansphincs.py` is an unmodified copy of
`evm/sphincs.py` from [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs)
at commit `b8baf1bfaf5037632236cad4cb3479dfc36985fb` (dual-licensed MIT / Apache-2.0).

AI tools assisted with implementation and review.

