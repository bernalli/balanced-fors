# Lean-Proved 2019 DSPR Integration for Balanced-FORS

**External formal proof reference:** `anthropics/crypto-notes`, `notes/000011-bitcoin-upgrade` (Chapter 12, Appendix H `appendices/h-second-preimages.md`, `lean/Challenge.lean`, `lean/Solution.lean`, `lean/Spec/Dspr.lean`, `lean/Spec/DsprForms.lean`).

**Target scheme:** `Balanced-FORS` over `ethereum/lean-sphincs@b8baf1bfaf5037632236cad4cb3479dfc36985fb` (`N = 20` B = 160 bits, `LAYERS = (5, 5, 20)`, FORS `K = 17, A = 10`, WOTS+C `V = 40, W = 16, T = 375`, `SIG = 6,772` B).

## 1. The 2019 DSPR Conjecture and Lean-Checked Theorems

In tight multi-target security reductions for SPHINCS+, SLH-DSA, leanSPHINCS, and SHRINCS (Bernstein–Hülsing [ePrint 2019/492](https://eprint.iacr.org/2019/492), SPHINCS+ [ePrint 2019/1086](https://eprint.iacr.org/2019/1086) Conjecture 16 & Table 2, Hülsing–Kudinov [ePrint 2022/346](https://eprint.iacr.org/2022/346)), single-function multi-target preimage resistance (`SM-PRE`) reduces to `3 · SM-TCR + SM-DSPR`.

An input `m_j` under hidden seed `P` and tweak `T_j` is **lone** if no other message of its length hashes to the same value under `(P, T_j)`. In `SM-DSPR` with a collection oracle, the adversary collects targets `(T_j, m_j)` under pairwise distinct tweaks, learns `P`, makes up to `q` classical or quantum queries to `H`, and claims a target is lone. Let `R` and `W` be the probabilities of a right and wrong claim; Kudinov's bit-game advantage equals `max(0, R - W)`.

Previously, only a single-target quantum bound was known, so multiplying by the target count `T_targets` lost `log2(T_targets)/2` quantum bits (`30.66` bits on SHRINCS's `2^61.32` targets, dropping quantum security from `58.02` to `30.84` bits).

`anthropics/crypto-notes` (`000011-bitcoin-upgrade/lean/`) proves all seven propositions in Lean 4 (checked from Lean's three standard axioms in `Challenge.lean` / `Solution.lean`):

| Lean theorem | Model | Bound | Premises |
|---|---|---|---|
| `dspr_classical` | ROM | `R - W <= (q + 1) / N`, and `R <= W` if `q + 1 <= 0.3 N` | `card Y <= D.card`, distinct target tweaks |
| `dspr_quantum` | QROM | `R - W <= 32 q^2 / N` | `32 <= card Y`, `card Y <= card S`, `card Y <= D.card`, distinct target tweaks |
| `dspr_bit_form` | ROM/QROM | `advantage D B = max 0 (R - W)` | Exact equivalence to Kudinov's bit definition |
| `dspr_row_classical` | ROM | `advantage <= (2q + 1) / N` | Implies Kudinov Table 6 classical row |
| `dspr_row_quantum` | QROM | `advantage <= 32 (q + 1)^2 / N` | Implies Kudinov Table 6 quantum row |
| `dspr_keys_classical` | ROM | `R - W <= (q + 1) / N`, `R <= W` if `q + 1 <= 0.3 N` | DM-DSPR (`card Y <= card M`) |
| `dspr_keys_quantum` | QROM | `R - W <= 16 q^2 / N` | DM-DSPR (`32 <= card Y <= card M`) |

**Why target count drops out:** In Step 2 of Appendix H, planting a second preimage on target `j` only perturbs `(P, T_j)`. Because target tweaks `T_j` are pairwise distinct, the second-stage query weights sum to at most the total query budget (`E[sum_j w_j(H)] <= q_2`), so `T_targets` cancels out completely.

## 2. Checking All Lean Premises for `Balanced-FORS` (`leanSPHINCS`)

`Balanced-FORS` is a **signer-only** occupancy restriction on the randomizer `R` ([`docs/security-note.md`](../docs/security-note.md)). It leaves `P`, `ADRSc`, FORS leaf secret sizes, and the verifier untouched. Checking the four Lean premises of `dspr_classical` and `dspr_quantum` on `leanSPHINCS` FORS leaves:

| Lean premise | `leanSPHINCS` / `Balanced-FORS` instantiation | Holds? |
|---|---|---|
| Output size `32 <= card Y` | `N = 2^160` (20-byte truncated Keccak-256 `th()`) | Yes (`2^160 >= 32`) |
| Seed space `card Y <= card S` | Public seed `P` is 20 bytes (`|S| = 2^160 = N`) | Yes |
| Message set `card Y <= D.card` | FORS leaf secrets are 20 bytes (`|D| = 2^160 = N`) | Yes |
| Pairwise distinct target tweaks (`Spec/Dspr.lean`) | `ADRSc = (layer=0, tree=index>>5, type=3, keypair=index&31, height=0, idx=(c<<10)+i)` uniquely names `(index, c, i)` across all `M * 17 * 1024` leaves | Yes |

### Eliminated Quantum Reduction Loss on `leanSPHINCS` / `Balanced-FORS`

| Profile | Active FORS instances `M` | FORS leaf targets `T = M * 17 * 1024` | Classical `0`-adv cutoff (`0.3 N`) | Quantum `SM-DSPR` with Lean theorem (`32 q^2 / N = 1`) | Naive union bound (`T * 32 q^2 / N = 1`) | Quantum bits recovered |
|---|---:|---:|---:|---:|---:|---:|
| `SHRINCS-0.2.0` (cross-check, `N=2^128`) | `2^45` | `2^61.32` | `2^126.26` | `2^61.50` | `2^30.84` | `+30.66` |
| `leanSPHINCS STANDARD (b=10, N=2^160)` | `2^20` | `2^34.09` | `2^158.26` | `2^77.50` | `2^60.46` | `+17.04` |
| `leanSPHINCS AUTOMATED (b=20, N=2^160)` | `2^30` | `2^44.09` | `2^158.26` | `2^77.50` | `2^55.46` | `+22.04` |

## 3. Exact Division of Labor: What DSPR Proves vs. What `Balanced-FORS` Strengthens

Keeping the two security terms strictly separate avoids overclaiming:

1. **Multi-target hash inversion (`SM-PRE <= 3 · SM-TCR + SM-DSPR`) — closed by the Lean DSPR theorem.**
   - Proves that exposing up to `2^34.09` (`STANDARD`) or `2^44.09` (`AUTOMATED`) tweaked FORS leaves does **not** degrade `SM-DSPR` with target count: classical advantage is identically `0` below `2^158.26` queries and quantum advantage stays `<= 32 q^2 / 2^160` (threshold `2^77.50` queries, independent of `T`).
   - This applies identically to vanilla `leanSPHINCS` and `Balanced-FORS` because the FORS tweak geometry and leaf preimage width are unchanged.

2. **FORS subset-resilience / cover probability (`cover`) — strengthened by `Balanced-FORS` bounded leaf reuse (`max_load <= r_cap`).**
   - DSPR does **not** bound FORS subset-resilience (`cover`). In vanilla stateless `leanSPHINCS`, uniform random slot selection produces a Poisson load tail (reaching `max_load >= 4` on `STANDARD` at `130,687` signatures), making the FORS cover term the bottleneck that caps signature budgets.
   - `Balanced-FORS` enforces `max_load <= r_cap` per FORS slot (`r_cap = 1` or `2`) within each bitmap lifetime, eliminating the Poisson tail. After `w` complete volatile-RAM wipes, every slot still has `max_load <= (w + 1) * r_cap`.

### Combined Cover vs. DSPR Table (`N = 2^160`, `K = 17`, `A = 10`)

Values produced live by `python3 proof/verify_dspr_bound.py`:

| Profile | Mode | Max load `r` | Signatures | Cover classical (`-log2(cover)`) | Cover quantum (`-0.5 log2(4·cover)`) | `SM-DSPR` quantum (Lean theorem) | `SM-DSPR` quantum (naive union) |
|---|---|---|---:|---:|---:|---:|---:|
| `STANDARD` | Vanilla stateless | Poisson tail | 130,687 | 161.24 | 79.62 | 77.50 | 60.46 |
| `STANDARD` | `Balanced-FORS (r_cap=1)` | `<= 1` | 943,718 (`7.22×`) | 180.00 | 89.00 | 77.50 | 60.46 |
| `STANDARD` | `Balanced-FORS (r_cap=2)` / 1 wipe | `<= 2` | 1,887,435 (`r_cap=2`) / 1,887,436 (1 wipe) | 163.01 | 80.51 | 77.50 | 60.46 |
| `STANDARD` | `Balanced-FORS (r_cap=1, 2 wipes)` | `<= 3` | 2,831,154 | 153.08 | 75.54 | 77.50 | 60.46 |
| `STANDARD` | `Balanced-FORS (r_cap=1, 3 wipes)` | `<= 4` | 3,774,872 | 146.04 | 72.02 | 77.50 | 60.46 |
| `AUTOMATED` | Vanilla stateless | Poisson tail | 33,981,680 | 159.35 | 78.68 | 77.50 | 55.46 |
| `AUTOMATED` | `Balanced-FORS (r_cap=1)` | `<= 1` | 966,367,641 (`28.44×`) | 170.00 | 84.00 | 77.50 | 55.46 |
| `AUTOMATED` | `Balanced-FORS (r_cap=2)` / 1 wipe | `<= 2` | 1,932,735,281 (`r_cap=2`) / 1,932,735,282 (1 wipe) | 153.01 | 75.51 | 77.50 | 55.46 |
| `AUTOMATED` | `Balanced-FORS (r_cap=1, 2 wipes)` | `<= 3` | 2,899,102,923 | 143.08 | 70.54 | 77.50 | 55.46 |
| `AUTOMATED` | `Balanced-FORS (r_cap=1, 3 wipes)` | `<= 4` | 3,865,470,564 | 136.04 | 67.02 | 77.50 | 55.46 |

## 4. Explicit Assumptions and Non-Goals

- **Random-oracle instantiation:** The Lean theorems hold in the ROM/QROM for ideal random functions; instantiating with 20-byte truncated Keccak-256 (`512`-bit capacity) rests on standard sponge indifferentiability.
- **Randomizer min-entropy loss (`Lemma 1`):** Rejection sampling over the active range, `2^s` shards, and fill ratio `f <= 0.90` reduces `R` min-entropy from `160` bits to `160 - g` (`146.68` bits at `STANDARD s=0`, `140.68` bits at `STANDARD s=6`, `156.68` bits at `AUTOMATED s=0`, `140.68` bits at `AUTOMATED s=16`). This affects the hidden-randomizer term (`2^{-(160-g)}` classical / `2^{-(160-g)/2}` quantum), not `SM-DSPR`.
- **Full scheme formalization boundary:** Upstream's Lean 4 proof covers stateless `leanSPHINCS`; `000011-bitcoin-upgrade/lean/` proves `SM-DSPR`/`DM-DSPR` and SHRINCS `many_keys`. A machine-checked end-to-end Lean proof for the stateful occupancy bitmap itself remains future work.

## 5. Reproduce

```sh
python3 proof/verify_dspr_bound.py
python3 -m unittest discover -s proof -v
ruff check --no-cache proof/verify_dspr_bound.py proof/test_dspr_bound.py
```
