# Balanced FORS

This experiment adds occupancy tracking and contiguous index shards to the
leanSPHINCS signer. The wire format and verifier stay unchanged. Python uses
the standard library and the [pinned upstream module](https://github.com/ethereum/lean-sphincs/blob/b8baf1bfaf5037632236cad4cb3479dfc36985fb/evm/sphincs.py).
Rust uses the standard library with an empty dependency list.

See [`docs/security-note.md`](docs/security-note.md) for the ROM/RPM security
reduction sketch, crash-degradation table (`0–3` full volatile-RAM wipes), and
explicit non-goals.

## Reproduce

Run from the repository root with Python 3.11 or later and Rust with Cargo.

```sh
(
  cd rust
  cargo test --release
  cargo run --release -- --export-vectors ../tests/fixtures/real_vectors.json
  cargo run --release -- --bench
)
python3 -m unittest discover -s tests -v
ruff check --no-cache python/balanced_fors.py tests/test_balanced_fors.py
```

Ruff is optional. The Python suite passed 10 tests in 7.297 seconds. It checks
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
nonzero slots, including when a second use is allowed. The signer advances
the reference randomizer until the index belongs to the shard and has capacity.
If the reference randomizer is accepted, the signature matches vanilla signing
byte for byte. Skipping a candidate changes the signature while preserving
verification.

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
bitmap under a live key discards its use history.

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
| Key generation | 171323 |
| Signing | 21860 |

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
tree construction, which is `~21,860 µs` on `STANDARD`). `AUTOMATED` (`b = 20`)
allocates a real `128 MiB` packed bitmap across `R` replicas (`128 MiB / R` per
replica) using `Key::for_grinding_bench`.

**`STANDARD` (`b = 10`, `2^20` slots, `128 KiB` bitmap):**

| R | Starting fill | µs / sig (randomizer) | Keccak-256 / sig (randomizer) |
|---:|---:|---:|---:|
| 1 | 0% | 284.345 | 1,068.627 |
| 1 | 50% | 555.958 | 2,088.250 |
| 1 | 80% | 1,334.093 | 5,047.204 |
| 1 | 90% | 2,797.779 | 10,591.162 |
| 1 | 95% | 5,693.242 | 21,517.434 |
| 16 | 0% | 4,426.493 | 16,744.152 |
| 16 | 50% | 8,594.240 | 32,553.003 |
| 16 | 80% | 21,902.325 | 83,020.309 |
| 16 | 90% | 45,336.063 | 171,760.832 |
| 16 | 95% | 94,690.408 | 357,772.323 |

**`AUTOMATED` (`b = 20`, `2^30` slots, `128 MiB` bitmap):**

| R | Starting fill | µs / sig (randomizer) | Keccak-256 / sig (randomizer) |
|---:|---:|---:|---:|
| 1 | 0% | 1.271 | 2.000 |
| 1 | 50% | 0.958 | 2.969 |
| 1 | 80% | 2.031 | 5.996 |
| 1 | 90% | 3.675 | 11.374 |
| 1 | 95% | 6.601 | 20.581 |
| 16 | 0% | 6.146 | 18.219 |
| 16 | 50% | 9.346 | 33.770 |
| 16 | 80% | 22.170 | 80.940 |
| 16 | 90% | 45.306 | 164.584 |
| 16 | 95% | 92.172 | 327.638 |

## License and attribution

This repository is licensed under the [MIT License](LICENSE).
`python/upstream_leansphincs.py` is an unmodified copy of
`evm/sphincs.py` from [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs)
at commit `b8baf1bfaf5037632236cad4cb3479dfc36985fb` (dual-licensed MIT / Apache-2.0).

AI tools assisted with implementation and review.

