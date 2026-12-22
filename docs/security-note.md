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
R0 = keccak256(prf ‖ P ‖ FRAME ‖ m)[:20]            # unchanged; optional hedging (not implemented in PoC) in Lemma 5
for i = 0, 1, 2, ...:
    R = (R0 + i) mod 2^160
    (F, I) = digest(R, P, root, m)
    if I in shard(replica) and cnt[local(I)] < r_cap: break
sig = upstream signature under R
require verify(pk, m, sig)                           # verify-before-release
cnt[local(I)] += 1                                   # recorded once verified, before release
```

- **Occupancy bitmap `cnt`.** Volatile, 1 bit per slot (`r_cap = 1`) or 2 bits (supporting `r_cap = 2` in this PoC, and up to `r_cap ≤ 3` in the 2-bit format). Size is 128 KiB for Standard and 128 MiB for Automated at 1 bit; `2^s` replicas owning disjoint index prefixes each hold `128 MiB / 2^s`.
- **Idempotency cache.** A bounded LRU map `m → (R, I, sig)` returns cached bytes for byte-identical retries and consumes no slot.
- **Rotation stop.** Signing halts and the key must be rotated at `max_fill_ratio = 0.90`, enforced per shard. At `r_cap = 1` this allows 943,718 signatures on Standard (7.22 × `q_std`) and 966,367,641 on Automated (28.44 × `q_auto`).
- **Invariant.** Within one bitmap lifetime no slot opens more than `r_cap` FORS leaf sets. Disjoint shards make this hold across replicas without coordination.
- **Compatibility.** Every output is a valid upstream signature. With an empty bitmap and `s = 0` the acceptance rule is exactly upstream's.

**Adversary.** Adaptive chosen-message (EUF-CMA), `q_H` classical hash queries, full knowledge of the bitmap, no physical access except where Lemma 5 says otherwise. The digest is modelled as a random oracle (justified for the Keccak sponge by indifferentiability in the random permutation model). `R0` is modelled as a PRF output.

## 2. ROM/RPM Security Reduction Sketch

Notation: `f ≤ 0.90` is the fill ratio and `p_FORS(r) = (1 − (1 − 2^-10)^r)^17`.

### Lemma 1 (No FORS Digest Bias)

*Claim.* For the accepted `R`, `F` is uniform on `{0,1}^170` and independent of `I`, of the bitmap, and of the adversary's view before release. Moreover `Pr[R = ρ] ≤ 2^(g−160)` for every `ρ`, where `2^-g` lower-bounds the per-candidate acceptance probability.

*Sketch.* The candidates `R0 + i` are distinct oracle inputs, so their outputs are independent with i.i.d. uniform bits. The acceptance predicate reads only `I` and the bitmap. The bitmap is a function of the `I` fields of earlier digests and is constant during the loop. Rejection sampling on `I` therefore leaves the conditional law of the disjoint `F` bits unchanged.

For the entropy bound, `R0` is pseudo-uniform, so averaged over the oracle

`Pr[R = ρ] ≤ Σ_i Pr[R0 = ρ − i] · (1 − 2^-g)^i ≤ 2^(g−160)`.

Here `g = log2(1/φ) + s + log2(1/(1 − f))`, which is at most `13.33 + s` on Standard and `3.33 + s` on Automated. So `g ≤ 20`, leaving at least 140 bits of min-entropy in `R`, whenever `s ≤ 6` (Standard) or `s ≤ 16` (Automated). Upstream has `g = 10` and `g = 0`. The expected signing cost is `2^g` digest evaluations.

The entropy bound is what keeps the adversary from querying the accepted point before release. The corresponding term is already present upstream, and this construction weakens it by at most `s + 3.33` bits.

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

### Lemma 4 (Graceful Crash Degradation: Why No HSM Is Required)

*Claim.* After `w` complete, unrecovered wipes of the volatile state, every slot has load at most `(w + 1) · r_cap`. The cover term is then at most `φ · p_FORS((w + 1) · r_cap)`.

*Sketch.* Each bitmap lifetime contributes at most `r_cap` openings per slot. The fill counter is lost with the bitmap, so each lifetime may again run to the 0.90 stop.

Worst case at `r_cap = 1`, charging every slot at maximum load:

| Wipes `w` | Max load `r` | Standard (bits) | Automated (bits) | Signatures issued (Standard / Automated) |
|---|---|---|---|---|
| 0 | 1 | 180.00 | 170.00 | 943,718 / 966,367,641 |
| 1 | 2 | 163.01 | 153.01 | 1,887,436 / 1,932,735,282 |
| 2 | 3 | 153.08 | 143.08 | 2,831,154 / 2,899,102,923 |
| 3 | 4 | 146.04 | 136.04 | 3,774,872 / 3,865,470,564 |

- **Consequence.** After three total wipes the cover term is still `2^-146.04` on Standard and `2^-136.04` on Automated. The bitmap therefore needs no rollback-protected or synchronously persisted storage. A stale snapshot behaves like one wipe for the slots consumed after it was taken. This concerns signing state only; protecting `SK` confidentiality is a separate requirement.
- **Contrast with stateful schemes.** In XMSS/LMS-style schemes a single state rollback reuses a one-time key. Two WOTS signatures under one key expose the lower digit on every chain, and forgery then needs only a feasible message grind. This is an immediate, practical loss of unforgeability for the affected leaf; it is not literal recovery of the master secret.
- **Condition.** The bound is parameterised by `w`, which the mechanism cannot count for itself. The operator must bound it, for example with a coarse persistent restart counter or rotation after a set number of restarts.

### Lemma 5 (Why Optional Hedging & Verify-Before-Release Matter)

**Deterministic `R0` and hedging.**

- With deterministic `R0`, a repeated message replays the same computation. This helps trace averaging and lets a fault adversary drive the same hypertree path twice.
- Optional hedging (design note; **not implemented in this PoC**, which uses deterministic `R0`) uses `R0 = keccak256(prf ‖ P ‖ FRAME ‖ ρ ‖ m)[:20]` with fresh `ρ`. It is verifier-transparent because `verify` never inspects `R`, and Lemmas 1–4 are unaffected. If the randomness source fails, it reduces to the deterministic case.
- Hedging removes idempotence, so the LRU cache is what keeps retries from consuming slots. Outside the cache window a re-sign consumes one fresh slot in either mode and never violates the cap.
- Hedging is not a DPA countermeasure for the secret-seed PRF calls that derive FORS and WOTS+C secrets. Those need implementation-level protection.

**Verify-before-release.**

- The grafting attack needs one WOTS+C key to sign two different subtree roots. The fixed-sum encoding (`T = 375`) then exposes the per-chain minimum digit, which permits a signature on an adversary-chosen root.
- Verifying against `pk` before release blocks every accidental or transient fault that leaves the signature inconsistent with `root`. This covers a corrupted FORS opening or authentication node, a wrong WOTS+C chain length, a flipped output byte, and a WOTS+C signature over a root that the released path does not reproduce.
- It does not block a *consistent* fault. If a corrupted off-path node feeds both the released authentication path and the subtree root signed by the layer above, the signature verifies and still exposes a second signed root. Blocking this needs redundant subtree-root computation or integrity-checked cached upper-layer roots and signatures.
- On verification failure no signature byte is released, the slot is not consumed (`total_count` is unchanged so a deterministic retry reuses the same `R` and slot without leaking a second FORS opening), and the event is treated as a fault.

## 3. Honest Limits & Non-Goals (Zero-Smoke)

- **Pure stateless use gains nothing.** A cold wallet restored from seed with no RAM persistence between transactions always sees an empty bitmap. It degrades cleanly to vanilla `leanSPHINCS`, and upstream's budget (`q_std = 130,687`) applies.
- **Signature size is unchanged.** The wire signature stays 6,772 B. One signature still fills 82.7% of a FOCIL 8 KiB inclusion list, so that saturation is not improved.
- **Fill-level and timing side channel.** Mean loop iterations scale as `1/(1 − f)`: 10× at 90% fill, 20× at 95%, 100× at 99%. An observer who can time signing learns the approximate fill level. This is not secret from anyone who sees all signatures (Lemma 2), but it does reveal signing volume to an observer who does not. The hard 90% rotation stop caps the slowdown at 10× and keeps the signer out of the above-95% regime.
- **Multi-replica shard linkability (and keyed-permutation mitigation).** Contiguous index intervals `[id·M/R, (id+1)·M/R)` allow an on-chain observer to group transactions signed by the same replica or device. When `R > 1` privacy matters, map `index` through a keyed bijection `P_k(index)` (such as a 4-round Feistel permutation keyed by `SK.prf` over the `b + 10` active index bits) before assigning `local_slot` and shard ranges: shards stay disjoint with `M/R` bitmap RAM and zero verifier changes, while on-chain indices remain indistinguishable from uniform across replicas to observers without `SK.prf`.
- **Outside the upstream formal proof.** Upstream's Lean 4 proof covers the pure-stateless signer. The occupancy-bounded reduction sketched here must be formalised before this variant is treated as formally verified.
- **RAM write access.** An attacker who can write signer memory can reset bitmap bits, which is equivalent to forced wipes (Lemma 4). The same attacker already holds `SK` in that memory space. A bitmap stored outside the `SK` trust boundary needs equivalent integrity protection.
- **Wipe count is an operational bound.** Lemma 4 holds only for the number of wipes the operator can actually bound.
- **Sketch only.** The lemmas are reduction sketches in the classical ROM. No quantum (QROM) analysis and no strong-unforgeability claim is made.
- **Fault coverage is partial.** Verify-before-release does not detect consistent faults (Lemma 5).
