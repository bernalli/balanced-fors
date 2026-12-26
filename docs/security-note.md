# Soft-State Balanced-FORS + Prefix-Sharded Signing: Security Note

**Target:** `ethereum/lean-sphincs@b8baf1bfaf5037632236cad4cb3479dfc36985fb` (`evm/sphincs.py`), `N = 20` B, `LAYERS = (5, 5, 20)`, FORS `K = 17, A = 10`, WOTS+C `V = 40, W = 16, T = 375`, `SIG = 6,772` B.

**Scope:** signer-only change. Upstream behaviour and figures (`q_std`, `q_auto`, the 159-bit single-user figure, the 128-bit and 144-bit multi-user reference levels) are quoted from upstream and not re-derived here. All bit levels are classical and concern the FORS cover term unless stated otherwise.

## 1. Model & Exact Change vs. `ethereum/lean-sphincs@b8baf1b`

**Upstream (unchanged).**

- `digest(R, P, root, m)` computes `d = keccak256(R ‖ P ‖ root ‖ FRAME ‖ m)`. The first 22 bytes yield `F`, the 170 bits forming 17 FORS indices in `[0, 1024)`. The next 5 bytes yield the 30-bit hypertree `index` `I`, with `top_leaf = (I >> 10) mod 2^20`.
- `sign()` derives `R0 = keccak256(prf ‖ P ‖ FRAME ‖ m)[:20]` and accepts the first `R = (R0 + i) mod 2^160` with `top_leaf < 2^b`.
- `verify(pk, m, sig)` recomputes `digest(sig[:20], P, root, m)` and checks FORS plus three WOTS+C/Merkle layers against `root`. It never checks how `R` was chosen.

| Profile | `b` | Active slots `M` | Active fraction `φ` of the verifier's `2^30` | Upstream budget |
|---|---|---|---|---|
| `STANDARD` | 10 | `2^20 = 1,048,576` | `2^-10` | `q_std = 130,687` |
| `AUTOMATED` | 20 | `2^30 = 1,073,741,824` | `1` | `q_auto = 33,981,680` |

**Change (signer only; zero wire, public-key or verifier changes).**

```
for i = 0, 1, ..., i_max - 1:                        # i_max <= 2^32; optional hedging (not implemented in PoC) in Lemma 5
    R_i = keccak256(prf ‖ P ‖ FRAME ‖ m ‖ be32(i))[:20]   # 116 B input (single Keccak-f block)
    (F, I) = digest(R_i, P, root, m)                      # 120 B input (single Keccak-f block)
    if I in shard(replica) and cnt[local(I)] < r_cap: break
sig = upstream signature under R_i
require verify(pk, m, sig)                           # verify-before-release
cnt[local(I)] += 1                                   # recorded once verified, before release
```

- **Occupancy bitmap `cnt`.** Volatile, 1 bit per slot (`r_cap = 1`) or 2 bits (supporting `r_cap = 2` in this PoC, and up to `r_cap ≤ 3` in the 2-bit format). Size is 128 KiB for Standard and 128 MiB for Automated at 1 bit; `2^s` replicas owning disjoint index prefixes each hold `128 MiB / 2^s`.
- **Idempotency cache.** A bounded LRU map `m → (R, I, sig)` returns cached bytes for byte-identical retries and consumes no slot.
- **Rotation stop.** Signing halts and the key must be rotated at `max_fill_ratio = 0.90`, enforced per shard. At `r_cap = 1` this allows 943,718 signatures on Standard (7.22 × `q_std`) and 966,367,641 on Automated (28.44 × `q_auto`).
- **Invariant.** Within one bitmap lifetime no slot opens more than `r_cap` FORS leaf sets. Disjoint shards make this hold across replicas without coordination.
- **Compatibility.** Every output is a valid upstream signature and passes the unmodified upstream verifier with identical verification cost (920 Keccak-f permutations). With an empty bitmap and `s = 0` the acceptance check matches upstream's, but because `R_i` hashes `be32(i)` per attempt (116 B input) rather than stepping `R0 + i` from the 112 B upstream seed, outputs are **no longer byte-identical to upstream `sign()`**.

**Adversary.** Adaptive chosen-message (EUF-CMA), `q_H` classical hash queries, full knowledge of the bitmap, no physical access except where Lemma 5 says otherwise. The digest is modelled as a random oracle (justified for the Keccak sponge by indifferentiability in the random permutation model). The per-attempt randomizer map `i ↦ R_i = keccak256(prf ‖ P ‖ FRAME ‖ m ‖ be32(i))[:20]` is modelled as a PRF keyed by `prf`.

## 2. ROM/RPM Security Reduction Sketch

Notation: `f ≤ 0.90` is the fill ratio and `p_FORS(r) = (1 − (1 − 2^-10)^r)^17`.

### Lemma 1 (No FORS Digest Bias)

*Claim.* For the accepted `R = R_i`, `F` is uniform on `{0,1}^170` and independent of `I`, of the bitmap, and of the adversary's view before release. Moreover `Pr[R = ρ] ≤ min(i_max, 2^g) · 2^-160` for every `ρ`, where `i_max ≤ 2^32` is the attempt cap and `2^-g` lower-bounds the per-candidate acceptance probability under an honest bitmap.

*Sketch.* Distinct attempt indices `i ∈ [0, i_max)` produce distinct 116-byte PRF/RO inputs `prf ‖ P ‖ FRAME ‖ m ‖ be32(i)`, so the candidates `R_i` are i.i.d. uniform on `{0,1}^160`. In `digest(R_i, P, root, m)`, `F = d[0:22]` and `I = d[22:27]` are disjoint slices of the output. The acceptance predicate reads only `I` and the bitmap, which is a function of the `I` fields of earlier digests and is constant during the loop. Rejection sampling on `I` therefore leaves the conditional law of `F` uniform. Unlike `R0 + i`, a collision `R_i = R_j` for `i ≠ j` can occur (with probability at most `i_max^2 / 2^161`, i.e., `≤ 2^-97` even at `i_max = 2^32`); however, `R_j` was already evaluated and rejected for the same `(P, root, m)` and fixed bitmap, so repeating it repeats a rejected `I` and cannot bias the accepted `F`.

*Domain separation.* All Keccak-256 input domains have distinct lengths: upstream `R0` is 112 B, per-attempt `R_i` is 116 B (`prf` 32 + `P` 20 + `FRAME` 20 + `m` 40 + `be32(i)` 4, fitting inside one 136-byte Keccak-f rate block whose single-block maximum is 135 B), and `digest` is 120 B. All `th()` inputs are 62, 66, 82, 382, or 842 B (none is 116 B). Because Keccak padding is injective, these domains cannot overlap, and every `R_i` input begins with the secret `prf`.

For the min-entropy bound, averaged over the i.i.d. candidates and the oracle,

`Pr[R = ρ] ≤ Σ_{i < i_max} 2^-160 · (1 − 2^-g)^i ≤ min(i_max, 2^g) · 2^-160`.

Here `g = log2(1/φ) + s + log2(1/(1 − f))` **assumes an honest bitmap**; under an honest bitmap it is at most `13.33 + s` on Standard and `3.33 + s` on Automated, so `g ≤ 20` (leaving at least 140 bits of min-entropy in `R`) whenever `s ≤ 6` (Standard) or `s ≤ 16` (Automated). Upstream has `g = 10` and `g = 0`. The `i_max · 2^-160` union-bound term holds **unconditionally regardless of the bitmap** (152 bits at `i_max = 256`, 128 bits at `i_max = 2^32`). Replacing `R0 + i` with per-attempt `R_i` also eliminates arithmetic structure between candidates, so re-signs and replicas cannot be linked via `R' − R`.

Each attempt evaluates two single-block Keccak-f[1600] permutations (one for `R_i`, one for `digest`), so expected randomizer grinding cost is `2 · 2^g` Keccak-f permutations (2× the per-attempt grinding cost of `R0 + i`).

The entropy bound is what keeps the adversary from querying the accepted point before release. The corresponding term is already present upstream, and under an honest bitmap this construction weakens it by at most `s + 3.33` bits.

### Lemma 2 (Public Bitmap / Last-Remaining-Slot Non-Advantage)

*Claim.* For any oracle query `(R*, m*)` with `m*` never signed, made before or after any release and with full knowledge of the bitmap, the probability that it ever becomes a valid FORS cover is at most `φ · p_FORS(r_cap)`.

*Sketch.*

- **The bitmap was never secret.** Each released signature carries `R`, so anyone can recompute `I`. The bitmap is a function of the public transcript, plus slots consumed by unreleased signatures.
- **(a) Unused slots.** A slot with `r = 0` has no revealed FORS secret. A forgery there needs a preimage or target-second-preimage on 160-bit Keccak outputs, or a WOTS+C forgery. These are upstream's hash terms and are unchanged.
- **(b) One unused slot `idx*` remaining.** The adversary knows where the next signature lands, but that fixes only the 30 index bits, which it can already choose by grinding. The 17 leaves to be opened are the `F` bits of a digest whose input `R` derives from the secret `prf`. By Lemma 1 they are fresh and uniform until release, so any precomputed target `F*` is matched with probability `2^-170`.
- **After release.** `idx*` has `r = 1` and the cap forbids a second opening, so later queries succeed with probability `p_FORS(1) = 2^-170`.

Lemma 3 already charges every slot at the cap, so the choice of which slot to target yields no further gain.

### Lemma 3 (Tight `coverMax` Bound)

*Claim.* Per fresh query, `cover ≤ coverMax = φ · p_FORS(r_cap)`, and `Pr[cover forgery] ≤ q_H · coverMax`.

`p_FORS(r)` is the exact expectation over uniform signed digests. `(r · 2^-10)^17` is a deterministic ceiling that holds for any placement of opened leaves.

| `r` | `p_FORS(r)` | Ceiling `(r · 2^-10)^17` | Standard cover `2^-10 · p_FORS(r)` | Automated cover `1.0 · p_FORS(r)` |
|---|---|---|---|---|
| 1 | `2^-170.00` | `2^-170.00` | `2^-180.00` | `2^-170.00` |
| 2 | `2^-153.01` | `2^-153.00` | `2^-163.01` | `2^-153.01` |
| 3 | `2^-143.08` | `2^-143.06` | `2^-153.08` | `2^-143.08` |
| 4 | `2^-136.04` | `2^-136.00` | `2^-146.04` | `2^-136.04` |
| 5 | `2^-130.58` | `2^-130.53` | `2^-140.58` | `2^-130.58` |
| 6 | `2^-126.12` | `2^-126.06` | `2^-136.12` | `2^-126.12` |

- **`r_cap = 1`.** The cover term is `2^-180` on Standard and `2^-170` on Automated, below upstream's `2^-159` single-user figure on both profiles. Counting the 0.90 fill gives `2^-180.15` and `2^-170.15`.
- **`r_cap = 2`.** Standard is `2^-163.01`, still below `2^-159`. Automated is `2^-153.01`, which does not reach 159 bits but sits 25 bits above a 128-bit level and 9 bits above the 144-bit multi-user level.
- **Why the cap helps.** A stateless signer places signatures in i.i.d. uniform slots, so its cover term is driven by the tail of slots hit several times. The cap removes that tail, which is why more signatures are compatible with a smaller cover term.
- **What this does not show.** The hash terms on 160-bit outputs are unchanged. Capping makes the cover term non-binding; it does not raise overall security above upstream's non-cover terms or the 160-bit hash floor.

### Lemma 4 (Graceful Crash Degradation Under Benign Wipes)

*Claim.* After `w` complete, unrecovered benign wipes of the volatile state, every slot has load at most `(w + 1) · r_cap`. The cover term is then at most `φ · p_FORS((w + 1) · r_cap)`.

*Sketch.* Each bitmap lifetime contributes at most `r_cap` openings per slot. The fill counter is lost with the bitmap, so each lifetime may again run to the 0.90 stop.

Worst case at `r_cap = 1`, charging every slot at maximum load:

| Wipes `w` | Max load `r` | Standard (bits) | Automated (bits) | Signatures issued (Standard / Automated) |
|---|---|---|---|---|
| 0 | 1 | 180.00 | 170.00 | 943,718 / 966,367,641 |
| 1 | 2 | 163.01 | 153.01 | 1,887,436 / 1,932,735,282 |
| 2 | 3 | 153.08 | 143.08 | 2,831,154 / 2,899,102,923 |
| 3 | 4 | 146.04 | 136.04 | 3,774,872 / 3,865,470,564 |

- **Consequence.** Against benign crashes or stale snapshots, after three total wipes the cover term is still `2^-146.04` on Standard and `2^-136.04` on Automated. For benign crash recovery alone, the bitmap therefore does not require synchronous per-signature persistence. A stale snapshot behaves like one wipe for the slots consumed after it was taken. **This assumes the bitmap is inside the signer's integrity boundary**; an attacker who can actively mask and reset bitmap bits is *not* bounded by `w` wipes (see Section 3). Protecting `SK` confidentiality is a separate requirement.
- **Contrast with stateful schemes.** In XMSS/LMS-style schemes a single state rollback reuses a one-time key. Two WOTS signatures under one key expose the lower digit on every chain, and forgery then needs only a feasible message grind. This is an immediate, practical loss of unforgeability for the affected leaf; it is not literal recovery of the master secret.
- **Condition.** The bound is parameterised by `w`, which the mechanism cannot count for itself. The operator must bound it, for example with a coarse persistent restart counter or rotation after a set number of restarts.

### Lemma 5 (Why Optional Hedging & Verify-Before-Release Matter)

**Deterministic `R_i` and hedging.**

- With deterministic `R_i`, a repeated message replays the same computation. This helps trace averaging and lets a fault adversary drive the same hypertree path twice.
- Optional hedging (design note; **not implemented in this PoC**, which uses deterministic `R_i`) uses `R_i = keccak256(prf ‖ P ‖ FRAME ‖ ρ ‖ m ‖ be32(i))[:20]` with fresh **fixed-length** `ρ` satisfying `1 ≤ |ρ| ≤ 19` B and `|ρ| ≠ 4` (for example `|ρ| = 16` B, a 132 B input). The upper bound keeps the `116 + |ρ|` B input within one Keccak-f rate block (`≤ 135` B). Excluding `|ρ| = 4` keeps it distinct from the 120 B `digest` length, the lower bound keeps it distinct from the 116 B deterministic `R_i`, and lengths in `[117, 135]` never coincide with the 112 B `R0` or any `th()` length. Fixing `|ρ|` keeps the encoding injective. It is verifier-transparent because `verify` never inspects `R`, and Lemmas 1–4 are unaffected. If the randomness source fails, it reduces to the deterministic case.
- Hedging removes idempotence, so the LRU cache is what keeps retries from consuming slots. Outside the cache window a re-sign consumes one fresh slot in either mode and never violates the cap.
- Hedging is not a DPA countermeasure for the secret-seed PRF calls that derive FORS and WOTS+C secrets. Those need implementation-level protection.

**Verify-before-release.**

- The grafting attack needs one WOTS+C key to sign two different subtree roots. The fixed-sum encoding (`T = 375`) then exposes the per-chain minimum digit, which permits a signature on an adversary-chosen root.
- Verifying against `pk` before release blocks every accidental or transient fault that leaves the signature inconsistent with `root`. This covers a corrupted FORS opening or authentication node, a wrong WOTS+C chain length, a flipped output byte, and a WOTS+C signature over a root that the released path does not reproduce.
- It does not block a *consistent* fault. If a corrupted off-path node feeds both the released authentication path and the subtree root signed by the layer above, the signature verifies and still exposes a second signed root. Blocking this needs redundant subtree-root computation or integrity-checked cached upper-layer roots and signatures.
- On verification failure no signature byte is released, the slot is not consumed (`total_count` is unchanged so a deterministic retry reuses the same `R` and slot without leaking a second FORS opening), and the event is treated as a fault.

## 3. Honest Limits & Non-Goals

- **Pure stateless use gains nothing.** A cold wallet restored from seed with no RAM persistence between transactions always sees an empty bitmap. It degrades cleanly to vanilla `leanSPHINCS`, and upstream's budget (`q_std = 130,687`) applies.
- **Signature size is unchanged.** The wire signature stays 6,772 B. One signature still fills 82.7% of a FOCIL 8 KiB inclusion list, so that saturation is not improved.
- **Fill-level and timing side channel.** Mean loop iterations scale as `1/(1 − f)`: 10× at 90% fill, 20× at 95%, 100× at 99%. An observer who can time signing learns the approximate fill level. This is not secret from anyone who sees all signatures (Lemma 2), but it does reveal signing volume to an observer who does not. The hard 90% rotation stop caps the slowdown at 10× and keeps the signer out of the above-95% regime.
- **Multi-replica shard linkability (and keyed-permutation mitigation).** Contiguous index intervals `[id·M/R, (id+1)·M/R)` allow an on-chain observer to group transactions signed by the same replica or device. When `R > 1` privacy matters, map `index` through a keyed bijection `P_k(index)` (such as a 4-round Feistel permutation keyed by `SK.prf` over the `b + 10` active index bits) before assigning `local_slot` and shard ranges: shards stay disjoint with `M/R` bitmap RAM and zero verifier changes, while on-chain indices remain indistinguishable from uniform across replicas to observers without `SK.prf`.
- **Outside the upstream formal proof.** Upstream's Lean 4 proof covers the pure-stateless signer. The occupancy-bounded reduction sketched here must be formalised before this variant is treated as formally verified.
- **Bitmap integrity boundary (attacker with bitmap write access).** An attacker who can write the bitmap is **not** equivalent to benign `w` wipes (Lemma 4). Masking most of the index space as occupied while resetting a small set of open slots after every signature amounts to steered placement with unbounded resets; with `ATTEMPTS = 2^32`, that collapses FORS security into a total break (concentrating signatures onto a handful of slots). If `SK` lives in the same memory space as the bitmap, an attacker with write access already holds `SK`. If `SK` is isolated in an HSM/TCB while the bitmap lives on an untrusted host, preserving 160-bit security requires **authenticated, rollback-protected occupancy state inside the TCB**—minimally a Merkle root of the bitmap plus a monotonic counter inside the TCB (which also bounds `w` for Lemma 4), with the host storing pages and supplying proofs.
- **Untrusted bitmap / attempt cap `i_max` (tripwire only, not a 160-bit fix).** Enforcing an attempt cap `i_max` inside an HSM against an untrusted host bitmap does not preserve 160-bit security. Suppose the host leaves `k_open` slots open (`p = k_open / 2^30 = φ · f_open` on both profiles) and resets them after every signature. Each signature aborts with probability `a = (1 − p)^i_max`; surviving `Q` signatures with probability `≥ 1/2` forces `p ≥ p_min = 1 − (1 − 2^(-1/Q))^(1/i_max) ≈ 1 − (ln 2 / Q)^(1/i_max)`. The open slots then receive `Poisson(λ = Q / (p · 2^30))` signatures each, behaving like stateless upstream restricted to `p · 2^30` leaves, with expected per-query forgery probability `C(Q, i_max) = p_min · E_Poisson[p_FORS(X)]`. All figures below are machine-reproduced by `python3 proof/capacity_sweep.py` (calibrated at `p = 1`, `Q = q_auto = 33,981,680`, where the exact formula yields **159.35 bits**, matching upstream's 159-bit figure):

  `AUTOMATED` full lifetime (`Q = 966,367,641`):

  | `i_max` | `f_open` min | `k_open` | `λ` | Mean-load bits (optimistic) | Expected bits (Poisson) | Grover (`≈ half`) | Quantum cover (`-0.5 log2(4C)`) |
  |---:|---:|---:|---:|---:|---:|---:|---:|
  | `128` | `0.1517` | `1.629e8` | `5.93` | `129.11` | **`113.77`** | `56.89` | `55.89` |
  | `256` | `0.0790` | `8.478e7` | `11.40` | `114.10` | **`103.97`** | `51.99` | `50.99` |
  | `2^32` (default) | `~5e-9` | `~5` | `~2e8` | — | **total break** | — | — |

  Where 160 classical bits is lost (compared to upstream stateless at `159.35` bits for `q_auto`):

  | `i_max` | 160-bit cutoff `Q` | `log2(Q)` | Bits at `q_auto` (`33,981,680`) | Bits at `Q = 307,200` |
  |---:|---:|---:|---:|---:|
  | `128` | `6,257,428` | `22.58` | `149.35` | `173.14` |
  | `256` | `3,720,604` | `21.83` | `144.88` | `171.52` |

  Liveness and security pull in opposite directions:
  - On `AUTOMATED` at 90% fill, per-signature honest abort chance is `2^-19.46` (`i_max = 128`) and `2^-38.91` (`i_max = 256`); integrated over `0 → 90%` fill, expected lifetime aborts are `10.41` at `128` vs. `7.27e-6` at `256`. Keeping lifetime aborts `≤ 2^-20` requires rotating at `≤ 79.37%` fill (`128`) or `≤ 89.29%` fill (`256`).
  - On `STANDARD` (`φ = 2^-10`), `i_max ∈ {128, 256}` is unusable: even with an empty bitmap an honest signer aborts `88.24%` (`128`) or `77.87%` (`256`) of the time. Keeping honest lifetime aborts `≤ 2^-20` up to 90% fill requires `i_max ≥ 228,524` (integrated `0 → 90%`, yielding `127.66` bits at `Q = 307,200`) or `i_max ≥ 282,821` (worst-case 90% fill, yielding `124.72` bits at `Q = 307,200`).
  - **Takeaway:** `i_max` downgrades a total break into `~104–114` bits over `AUTOMATED`, which is still worse than stateless upstream at `q_auto`. Treat `i_max` strictly as a defense-in-depth **tripwire** against extreme masking (`k_open ≪ p_min · 2^30`), and only with a **persistently latched** abort inside the TCB (a volatile latch can be cleared by power-cycling, and a non-latching error lets the host retry with a fresh mask).
- **Per-attempt grinding cost (2× Keccak-f).** Computing `R_i = keccak256(prf ‖ P ‖ FRAME ‖ m ‖ be32(i))[:20]` adds one 116-byte single-block Keccak-f[1600] permutation per attempt alongside the 120-byte `digest` call, doubling randomizer grinding cost from 1 to 2 Keccak-f permutations per candidate (while verifier cost remains invariant at 920 Keccak-f permutations).
- **Wipe count is an operational bound.** Lemma 4 holds only for the number of wipes the operator can actually bound.
- **Sketch only.** The lemmas are reduction sketches in the classical ROM. No quantum (QROM) analysis and no strong-unforgeability claim is made.
- **Fault coverage is partial.** Verify-before-release does not detect consistent faults (Lemma 5).
