#!/usr/bin/env python3
"""Verify the Lean-proved 2019 SM-DSPR / DM-DSPR bounds and their Balanced-FORS integration.

Source theorems (external public reference):
  anthropics/crypto-notes, notes/000011-bitcoin-upgrade:
    - Appendix H (appendices/h-second-preimages.md)
    - lean/Challenge.lean & lean/Solution.lean:
        dspr_classical, dspr_quantum, dspr_bit_form,
        dspr_row_classical, dspr_row_quantum,
        dspr_keys_classical, dspr_keys_quantum

All computations use Python's standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
import json
import math
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class SchemeDsprParams:
    """Parameters needed to check the Lean DSPR theorem hypotheses."""

    name: str
    hash_bits: int  # log2(N), where N = |Y|
    seed_bits: int  # log2(|S|), public seed P width
    msg_bits: int  # log2(|D|), target preimage width
    distinct_tweaks: bool  # each target (T_j, m_j) uses a unique tweak T_j
    num_targets: int  # total number of FORS leaf targets under one key


@dataclass(frozen=True)
class DsprCheckResult:
    name: str
    hypotheses_hold: bool
    failures: tuple[str, ...]
    targets_log2: float
    classical_zero_adv_log2: float
    classical_linear_log2: float
    quantum_with_theorem_log2: float
    quantum_naive_union_log2: float
    quantum_bits_recovered: float


@dataclass(frozen=True)
class BalancedForsRow:
    profile: str
    mode: str
    wipes: int
    max_load: int
    signatures: int
    cover_classical_bits: float
    cover_quantum_bits: float
    dspr_quantum_with_theorem_bits: float
    dspr_quantum_naive_union_bits: float


def lone_prob(n_outputs: int, n_messages: int | None = None) -> float:
    """Probability that a fixed target message has no second preimage in a random function."""
    if n_outputs <= 0:
        raise ValueError("n_outputs must be positive")
    m = n_outputs if n_messages is None else n_messages
    if m <= 0:
        raise ValueError("n_messages must be positive")
    return (1.0 - 1.0 / n_outputs) ** (m - 1)


def check_lean_dspr_hypotheses(params: SchemeDsprParams) -> DsprCheckResult:
    """Check all Lean hypotheses of `dspr_classical` and `dspr_quantum` and compute bit bounds.

    Lean premises in `Challenge.lean`:
      - `dspr_classical`: card Y <= D.card
      - `dspr_quantum`:   32 <= card Y, card Y <= card S, card Y <= D.card
      - game rule (`Spec/Dspr.lean`): target tweaks are pairwise distinct and never reused
        by non-target requests.
    """
    failures: list[str] = []
    if params.hash_bits < 5:
        failures.append(f"N = 2^{params.hash_bits} < 32 violates 32 <= card Y")
    if params.seed_bits < params.hash_bits:
        failures.append(
            f"|S| = 2^{params.seed_bits} < N = 2^{params.hash_bits} violates card Y <= card S"
        )
    if params.msg_bits < params.hash_bits:
        failures.append(
            f"|D| = 2^{params.msg_bits} < N = 2^{params.hash_bits} violates card Y <= D.card"
        )
    if not params.distinct_tweaks:
        failures.append("target tweaks are not pairwise distinct (violates Spec/Dspr.lean)")
    if params.num_targets <= 0:
        failures.append("num_targets must be positive")

    targets_log2 = math.log2(params.num_targets) if params.num_targets > 0 else 0.0
    # Classical: R <= W when q + 1 <= 0.3 * N; linear bound (q + 1)/N reaches 1 at q ~ N.
    classical_zero_adv_log2 = params.hash_bits + math.log2(0.3)
    classical_linear_log2 = float(params.hash_bits)
    # Quantum with Lean theorem: 32 * q^2 / N = 1 => q = sqrt(N / 32) => log2(q) = (n - 5) / 2.
    quantum_with_theorem_log2 = (params.hash_bits - 5.0) / 2.0
    # Naive single-target union bound: T * 32 * q^2 / N = 1 => log2(q) = (n - 5 - log2(T)) / 2.
    quantum_naive_union_log2 = (params.hash_bits - 5.0 - targets_log2) / 2.0
    quantum_bits_recovered = quantum_with_theorem_log2 - quantum_naive_union_log2

    return DsprCheckResult(
        name=params.name,
        hypotheses_hold=len(failures) == 0,
        failures=tuple(failures),
        targets_log2=round(targets_log2, 4),
        classical_zero_adv_log2=round(classical_zero_adv_log2, 4),
        classical_linear_log2=round(classical_linear_log2, 4),
        quantum_with_theorem_log2=round(quantum_with_theorem_log2, 4),
        quantum_naive_union_log2=round(quantum_naive_union_log2, 4),
        quantum_bits_recovered=round(quantum_bits_recovered, 4),
    )


def verify_classical_dp_bound(n_outputs: int) -> dict[str, float | int | bool]:
    """Exact DP verification of optimal classical SM-DSPR strategy on small N.

    Matches `000011-bitcoin-upgrade/scripts/bounds/dspr.py` section 4 using pure stdlib.
    State `k` = number of non-colliding hashes observed under the current target tweak.
    """
    if n_outputs < 32:
        raise ValueError("n_outputs must be >= 32")
    stop = [
        max(0.0, 2.0 * (1.0 - 1.0 / n_outputs) ** (n_outputs - 1 - k) - 1.0)
        for k in range(n_outputs)
    ]
    value = list(stop)
    first_positive_q: int | None = None
    max_excess = 0.0
    for q in range(n_outputs):
        gain = value[0]
        if gain > 0.0 and first_positive_q is None:
            first_positive_q = q
        bound = 0.0 if (q + 1) <= 0.3 * n_outputs else (q + 1) / n_outputs
        max_excess = max(max_excess, gain - bound)
        if gain > bound + 1e-12:
            raise AssertionError(
                f"Classical DP exceeded bound at N={n_outputs}, q={q}: {gain} > {bound}"
            )
        next_value = [0.0] * n_outputs
        for k in range(n_outputs - 1):
            cont = (1.0 - 1.0 / n_outputs) * value[k + 1] + (1.0 / n_outputs) * value[0]
            next_value[k] = max(stop[k], cont)
        next_value[n_outputs - 1] = max(stop[n_outputs - 1], 1.0)
        value = next_value

    return {
        "n_outputs": n_outputs,
        "first_positive_q": first_positive_q if first_positive_q is not None else n_outputs,
        "first_positive_q_plus_1_fraction": (
            (first_positive_q + 1) if first_positive_q is not None else n_outputs
        )
        / n_outputs,
        "max_excess_over_theorem": max_excess,
        "zero_below_0_3_N": first_positive_q is None or (first_positive_q + 1) > 0.3 * n_outputs,
    }


def verify_quantum_step3_constants(grid_steps: int = 80) -> dict[str, float | bool]:
    """Numerically verify Appendix H Step 3 combining constants (<= 32 SM-DSPR, <= 16 DM-DSPR).

    For N >= 32, pi <= (1 - 1/N)^(N-1) <= 3/8, so odds r = pi / (1 - pi) <= 3/5.
    """
    lone_ge_32_ok = all(lone_prob(1 << bits) <= 3.0 / 8.0 for bits in range(5, 40))
    lone_16_exceeds = lone_prob(1 << 4) > 3.0 / 8.0
    if not (lone_ge_32_ok and lone_16_exceeds):
        raise AssertionError("lone_prob threshold at N=32 failed")

    r = 3.0 / 5.0
    sqrt_r = math.sqrt(r)
    sm_max = 0.0
    for si in range(grid_steps + 1):
        share = si / grid_steps
        hide = math.sqrt(4.0 * share)
        plant = math.sqrt(4.0 * (1.0 + r) * (1.0 - share))
        for ti in range(grid_steps + 1):
            turn = (math.pi / 2.0) * (ti / grid_steps)
            c_t = math.cos(turn)
            s_t = math.sin(turn)
            # Maximize ((hide*cos + plant + sqrt(r)*(w + hide*sin))^2 - w^2) over w >= 0.
            # Quadratic in w: (r - 1)*w^2 + 2*sqrt(r)*A*w + A^2, where A = hide*cos + plant + sqrt(r)*hide*sin.
            a_val = hide * c_t + plant + sqrt_r * hide * s_t
            # Exact analytical maximum over w >= 0 is A^2 / (1 - r).
            val = (a_val * a_val) / (1.0 - r)
            sm_max = max(sm_max, val)

    # DM-DSPR (one stage, q1 = 0): A = sqrt(4*(1+r)), exact max over w >= 0 is A^2 / (1 - r) = 4*(1+r)/(1-r).
    dm_exact = 4.0 * (1.0 + r) / (1.0 - r)
    if sm_max > 32.0 + 1e-9 or dm_exact > 16.0 + 1e-9:
        raise AssertionError(f"Step 3 constants exceeded: sm={sm_max}, dm={dm_exact}")

    return {
        "lone_le_3_8_for_N_ge_32": lone_ge_32_ok,
        "lone_gt_3_8_for_N_16": lone_16_exceeds,
        "sm_dspr_max_coeff": round(sm_max, 6),
        "dm_dspr_exact_coeff": round(dm_exact, 6),
    }


def hypothesis_drop_witnesses(n_outputs: int = 1024) -> dict[str, float]:
    """Zero-query advantage when a required Lean DSPR hypothesis is dropped."""
    short_msg_adv = 2.0 * lone_prob(n_outputs, n_outputs // 2) - 1.0
    repeated_tweak_10_adv = 1.0 - (1.0 - lone_prob(n_outputs)) ** 10
    return {
        "n_outputs": n_outputs,
        "short_messages_zero_query_adv": round(short_msg_adv, 6),
        "repeated_tweak_10_targets_adv": round(repeated_tweak_10_adv, 6),
    }


def p_fors(load: int, k: int = 17, a: int = 10) -> float:
    """Exact FORS cover probability for a single instance signed `load` times."""
    if load < 0:
        raise ValueError("load must be non-negative")
    if load == 0:
        return 0.0
    return (1.0 - (1.0 - 2.0 ** (-a)) ** load) ** k


def vanilla_fors_cover(q_sigs: int, m_slots: int, phi: float, k: int = 17, a: int = 10) -> float:
    """Expected FORS cover probability under Poisson-approximated vanilla uniform sampling."""
    lam = q_sigs / m_slots
    total = 0.0
    # Sum Poisson(lam) * p_fors(r) until negligible.
    weight = math.exp(-lam)
    for r in range(1, 80):
        weight *= lam / r
        term = weight * p_fors(r, k=k, a=a)
        total += term
        if r > lam + 10 and term < 1e-100:
            break
    return phi * total


def shrincs_kudinov_crosscheck() -> dict[str, float]:
    """Reproduce Kudinov Table 5 / Appendix H figures for SHRINCS (N = 2^128, 2^40 stateless)."""
    targets = (1 << 45) * 10 * (1 << 13)  # 10 * 2^58 ~ 2^61.32 FORS leaf targets
    lam = 2.0**40 / 2.0**45
    gamma = 0.0
    w = math.exp(-lam)
    for r in range(1, 60):
        w *= lam / r
        gamma += (2.0**128) * w * (1.0 - (1.0 - 2.0 ** (-13)) ** r) ** 10

    terms = [
        (2, (1.0, 0.0, 2.0), (0.0, 0.0, 0.0)),  # PRF
        (32, (1.0, 4.0, 0.0), (2.0, 0.0, 4.0)),  # SM-UD
        (12, (4.0, 32.0, 4.0), (2.0, 0.0, 2.0)),  # SM-TCR and S-TCR
        (2, (2.0, 12.0, 0.0), (2.0, 0.0, 2.0)),  # SM-PRE
        (1, (2.0, 8.0, 2.0), (2.0, 0.0, 2.0)),  # SM-TCR-EXCL
        (1, (2.0 + gamma, 16.0 * gamma, 0.0), (0.0, 0.0, 0.0)),  # message hashes
    ]
    rest = [sum(cnt * price[i] for cnt, price, _ in terms) for i in range(3)]
    loss = [sum(cnt * extra[i] for cnt, _, extra in terms) for i in range(3)]

    def bits(c: float, a: float, b: float) -> tuple[float, float]:
        classical = 128.0 - math.log2(c)
        quantum = 64.0 + math.log2(2.0 / (b + math.sqrt(b * b + 4.0 * a)))
        return round(classical, 2), round(quantum, 2)

    pub_c, pub_q = bits(rest[0] + 2.0, rest[1] + 32.0, rest[2])
    thm_c, thm_q = bits(rest[0] + 1.0, rest[1] + 32.0, rest[2])
    lem_c, lem_q = bits(rest[0] + loss[0] + 1.0, rest[1] + loss[1] + 32.0, rest[2] + loss[2])
    _, naive_q = bits(rest[0], rest[1] + 32.0 * targets, rest[2])
    return {
        "targets_log2": round(math.log2(targets), 2),
        "published_conjecture_classical": pub_c,
        "published_conjecture_quantum": pub_q,
        "with_lean_theorem_classical": thm_c,
        "with_lean_theorem_quantum": thm_q,
        "with_lemma_4_1_classical": lem_c,
        "with_lemma_4_1_quantum": lem_q,
        "naive_union_bound_quantum": naive_q,
    }


def balanced_fors_integration_table() -> list[BalancedForsRow]:
    """Compute Balanced-FORS cover & DSPR security comparison for STANDARD and AUTOMATED."""
    profiles = [
        ("STANDARD", 10, 1 << 20, 2.0 ** (-10), 130_687, 943_718),
        ("AUTOMATED", 20, 1 << 30, 1.0, 33_981_680, 966_367_641),
    ]
    rows: list[BalancedForsRow] = []
    for name, _b, m_slots, phi, q_vanilla, q_bal_r1 in profiles:
        dspr = check_lean_dspr_hypotheses(
            SchemeDsprParams(
                name=f"leanSPHINCS-{name}",
                hash_bits=160,
                seed_bits=160,
                msg_bits=160,
                distinct_tweaks=True,
                num_targets=m_slots * 17 * 1024,
            )
        )
        # Vanilla stateless row
        cov_v = vanilla_fors_cover(q_vanilla, m_slots, phi)
        cov_v_c = -math.log2(cov_v)
        # Quantum cover term via Appendix G's 4 * q^2 * cover = 1 => q = 1 / (2 * sqrt(cover))
        cov_v_q = -0.5 * math.log2(4.0 * cov_v)
        rows.append(
            BalancedForsRow(
                profile=name,
                mode="Vanilla stateless",
                wipes=0,
                max_load=-1,  # unbounded Poisson tail
                signatures=q_vanilla,
                cover_classical_bits=round(cov_v_c, 2),
                cover_quantum_bits=round(cov_v_q, 2),
                dspr_quantum_with_theorem_bits=dspr.quantum_with_theorem_log2,
                dspr_quantum_naive_union_bits=dspr.quantum_naive_union_log2,
            )
        )
        # Balanced-FORS r_cap = 1 across w = 0..3 wipes (and r_cap = 2 at w = 0).
        # At r_cap = 2 the stop fires on the first use of the L-th slot, so only
        # L - 1 slots reach the cap: (L - 1) * 2 + 1 = 2L - 1 (see capacity_sweep.py).
        for mode, wipes, r_load, sigs in [
            ("Balanced-FORS (r_cap=1)", 0, 1, q_bal_r1),
            ("Balanced-FORS (r_cap=2)", 0, 2, 2 * q_bal_r1 - 1),
            ("Balanced-FORS (r_cap=1, 1 wipe)", 1, 2, 2 * q_bal_r1),
            ("Balanced-FORS (r_cap=1, 2 wipes)", 2, 3, 3 * q_bal_r1),
            ("Balanced-FORS (r_cap=1, 3 wipes)", 3, 4, 4 * q_bal_r1),
        ]:
            cov = phi * p_fors(r_load)
            cov_c = -math.log2(cov)
            cov_q = -0.5 * math.log2(4.0 * cov)
            rows.append(
                BalancedForsRow(
                    profile=name,
                    mode=mode,
                    wipes=wipes,
                    max_load=r_load,
                    signatures=sigs,
                    cover_classical_bits=round(cov_c, 2),
                    cover_quantum_bits=round(cov_q, 2),
                    dspr_quantum_with_theorem_bits=dspr.quantum_with_theorem_log2,
                    dspr_quantum_naive_union_bits=dspr.quantum_naive_union_log2,
                )
            )
    return rows


def effective_r_min_entropy(b: int, s: int, fill_ratio: float = 0.90) -> float:
    """Lemma 1 min-entropy of accepted randomizer R (bits) at profile b, 2^s replicas, fill f."""
    if b not in (10, 20):
        raise ValueError("b must be 10 (STANDARD) or 20 (AUTOMATED)")
    if not 0.0 <= fill_ratio < 1.0:
        raise ValueError("fill_ratio must be in [0, 1)")
    phi_inv_bits = 10.0 if b == 10 else 0.0
    g = phi_inv_bits + s + math.log2(1.0 / (1.0 - fill_ratio))
    return round(160.0 - g, 2)


def run_all() -> dict[str, object]:
    schemes = [
        SchemeDsprParams(
            name="SHRINCS-0.2.0",
            hash_bits=128,
            seed_bits=128,
            msg_bits=128,
            distinct_tweaks=True,
            num_targets=(1 << 45) * 10 * (1 << 13),
        ),
        SchemeDsprParams(
            name="Balanced-FORS / leanSPHINCS STANDARD (b=10)",
            hash_bits=160,
            seed_bits=160,
            msg_bits=160,
            distinct_tweaks=True,
            num_targets=(1 << 20) * 17 * (1 << 10),
        ),
        SchemeDsprParams(
            name="Balanced-FORS / leanSPHINCS AUTOMATED (b=20)",
            hash_bits=160,
            seed_bits=160,
            msg_bits=160,
            distinct_tweaks=True,
            num_targets=(1 << 30) * 17 * (1 << 10),
        ),
    ]
    return {
        "scheme_checks": [asdict(check_lean_dspr_hypotheses(s)) for s in schemes],
        "classical_dp": verify_classical_dp_bound(256),
        "quantum_step3": verify_quantum_step3_constants(),
        "hypothesis_drop_witnesses": hypothesis_drop_witnesses(1024),
        "shrincs_crosscheck": shrincs_kudinov_crosscheck(),
        "balanced_fors_table": [asdict(r) for r in balanced_fors_integration_table()],
        "r_min_entropy_at_90pct": {
            "STANDARD_s0": effective_r_min_entropy(10, 0),
            "STANDARD_s6": effective_r_min_entropy(10, 6),
            "AUTOMATED_s0": effective_r_min_entropy(20, 0),
            "AUTOMATED_s16": effective_r_min_entropy(20, 16),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    args = parser.parse_args()
    report = run_all()
    if args.json:
        print(json.dumps(report, indent=2))
        return

    print("=== 1. Lean DSPR Hypothesis & Bit-Recovery Check ===")
    for row in report["scheme_checks"]:
        print(
            f"  {row['name']}: ok={row['hypotheses_hold']}, targets=2^{row['targets_log2']:.2f}, "
            f"C(0-adv)=2^{row['classical_zero_adv_log2']:.2f}, "
            f"Q(theorem)=2^{row['quantum_with_theorem_log2']:.2f} vs "
            f"Q(naive)=2^{row['quantum_naive_union_log2']:.2f} "
            f"(+{row['quantum_bits_recovered']:.2f} bits recovered)"
        )

    print("\n=== 2. Small-N Classical DP & Quantum Step-3 Constants ===")
    dp = report["classical_dp"]
    q3 = report["quantum_step3"]
    wd = report["hypothesis_drop_witnesses"]
    print(
        f"  Classical DP (N={dp['n_outputs']}): zero below 0.3N = {dp['zero_below_0_3_N']}, "
        f"first positive (q+1)/N = {dp['first_positive_q_plus_1_fraction']:.3f}, "
        f"max excess = {dp['max_excess_over_theorem']:.2e}"
    )
    print(
        f"  Quantum Step 3: lone<=3/8 for N>=32 ({q3['lone_le_3_8_for_N_ge_32']}), "
        f"SM-DSPR coeff={q3['sm_dspr_max_coeff']} (<=32), "
        f"DM-DSPR coeff={q3['dm_dspr_exact_coeff']} (<=16)"
    )
    print(
        f"  Hypothesis drops (N={wd['n_outputs']}): |D|=N/2 -> 0-query adv={wd['short_messages_zero_query_adv']}, "
        f"repeated tweak (10 targets) -> adv={wd['repeated_tweak_10_targets_adv']}"
    )

    print("\n=== 3. SHRINCS Cross-Check (000011 Appendix H / Kudinov Table 5) ===")
    sc = report["shrincs_crosscheck"]
    print(
        f"  Targets=2^{sc['targets_log2']}: published={sc['published_conjecture_classical']}/{sc['published_conjecture_quantum']}, "
        f"theorem={sc['with_lean_theorem_classical']}/{sc['with_lean_theorem_quantum']}, "
        f"Lemma 4.1={sc['with_lemma_4_1_classical']}/{sc['with_lemma_4_1_quantum']}, "
        f"naive union Q={sc['naive_union_bound_quantum']}"
    )

    print("\n=== 4. Balanced-FORS Cover vs. Lean DSPR (N=2^160) ===")
    for row in report["balanced_fors_table"]:
        load_str = "Poisson" if row["max_load"] < 0 else f"<= {row['max_load']}"
        print(
            f"  [{row['profile']:9s}] {row['mode']:32s} load={load_str:7s} "
            f"sigs={row['signatures']:>13,d}  cover(C/Q)={row['cover_classical_bits']:6.2f}/{row['cover_quantum_bits']:5.2f}  "
            f"DSPR_Q(thm/naive)={row['dspr_quantum_with_theorem_bits']:.2f}/{row['dspr_quantum_naive_union_bits']:.2f}"
        )

    print("\n=== 5. Balanced-FORS Lemma 1 Randomizer Min-Entropy at 90% Fill ===")
    for k, v in report["r_min_entropy_at_90pct"].items():
        print(f"  {k}: {v:.2f} bits")


if __name__ == "__main__":
    main()
