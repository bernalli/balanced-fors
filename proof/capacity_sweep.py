"""Sweep the 90% rotation ceiling and the classical FORS cover bound."""

import argparse
import json
import math
import sys
from dataclasses import asdict, dataclass
from fractions import Fraction
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
import upstream_leansphincs as ref


@dataclass(frozen=True)
class Profile:
    name: str
    top_height: int
    q_vanilla: int

    @property
    def active_slots(self) -> int:
        return 1 << (sum(ref.LAYERS[:-1]) + self.top_height)


# Pinned upstream per-key budgets quoted in docs/security-note.md, section 1.
PROFILES = (
    Profile("STANDARD", ref.STANDARD, 130_687),
    Profile("AUTOMATED", ref.AUTOMATED, 33_981_680),
)
TARGET_BITS = (128, 160)
CAPS = (1, 2, 3)  # Cap 3 is modeled only; the Rust and Python signers accept 1 and 2.
REPLICAS = (1, 2, 4, 8, 16)
WIPES = range(4)


@dataclass(frozen=True)
class SweepPoint:
    profile: str
    target_bits: int
    r_cap: int
    replicas: int
    wipes: int
    max_load: int
    q_vanilla: int
    q_balanced: int
    multiplier: Fraction
    cover_ceiling: Fraction
    meets_cover_target: bool


def rotation_capacity(occupied_limit: int, r_cap: int) -> int:
    """Maximum signatures before a shard reaches its occupied-slot stop."""
    if occupied_limit == 0:
        return 0
    # Earlier slots may reach cap, while the last slot stops signing on its first use.
    return (occupied_limit - 1) * r_cap + 1


def sweep() -> list[SweepPoint]:
    points = []
    for profile, bits, cap, replicas, wipes in product(
        PROFILES, TARGET_BITS, CAPS, REPLICAS, WIPES
    ):
        occupied_limit = (9 * (profile.active_slots // replicas)) // 10
        epochs = wipes + 1
        max_load = epochs * cap
        q_balanced = epochs * replicas * rotation_capacity(occupied_limit, cap)
        # Lemmas 3 and 4 use the deterministic ceiling with all active slots charged at max load.
        active_fraction = Fraction(profile.active_slots, 1 << sum(ref.LAYERS))
        cover_ceiling = active_fraction * Fraction(max_load, 1 << ref.A) ** ref.K
        points.append(
            SweepPoint(
                profile.name,
                bits,
                cap,
                replicas,
                wipes,
                max_load,
                profile.q_vanilla,
                q_balanced,
                Fraction(q_balanced, profile.q_vanilla),
                cover_ceiling,
                cover_ceiling <= Fraction(1, 1 << bits),
            )
        )
    return points


def verifier_pieces() -> tuple[int, ...]:
    """Count Keccak-f invocations in the FORS part and each hypertree layer."""

    def permutations(input_bytes: int) -> int:
        return input_bytes // 136 + 1

    # Count the public seed and compressed address in each tweakable hash.
    prefix = ref.N + len(ref.adrs(0, 0, ref.TREE))
    leaf = permutations(prefix + ref.N)
    branch = permutations(prefix + 2 * ref.N)
    message = permutations(3 * ref.N + len(ref.FRAME) + ref.MSG_LEN)
    fors = ref.K * (leaf + ref.A * branch) + permutations(prefix + ref.K * ref.N)
    chain_steps = ref.V * (ref.W - 1) - ref.T
    wots = (
        permutations(prefix + ref.N + 4)
        + chain_steps * leaf
        + permutations(prefix + ref.V * ref.N)
    )
    return (message + fors, *(wots + height * branch for height in ref.LAYERS))


@dataclass(frozen=True)
class UntrustedHostPoint:
    label: str
    q_sigs: int
    i_max: int
    p_min: float
    k_open: float
    lam: float
    mean_load_bits: float
    poisson_bits: float
    grover_approx_bits: float
    quantum_cover_bits: float


def log_p_fors(load: float) -> float:
    """Natural log of p_FORS(load) = (1 - (1 - 2^-A)^load)^K."""
    if load <= 0.0:
        return -math.inf
    return ref.K * math.log(-math.expm1(load * math.log1p(-(2.0 ** -ref.A))))


def log_poisson_fors(lam: float) -> float:
    """Exact natural log of E_{X ~ Poisson(lam)}[p_FORS(X)] via log-sum-exp."""
    if lam <= 0.0:
        return -math.inf
    hi = max(200, int(lam + 30.0 * math.sqrt(lam) + 150))
    log_lam = math.log(lam)
    log_terms = [
        -lam + x * log_lam - math.lgamma(x + 1) + log_p_fors(x)
        for x in range(1, hi + 1)
    ]
    peak = max(log_terms)
    return peak + math.log(sum(math.exp(t - peak) for t in log_terms))


def untrusted_host_p_min(q_sigs: float, i_max: int) -> float:
    """Minimum open fraction p = k_open / 2^30 needed to survive q_sigs with prob >= 1/2."""
    if q_sigs <= 0.0 or i_max <= 0:
        raise ValueError("q_sigs and i_max must be positive")
    # Exact solution of (1 - (1 - p)^i_max)^q_sigs = 1/2.
    abort_max = -math.expm1(-math.log(2.0) / q_sigs)
    return -math.expm1(math.log(abort_max) / i_max)


def untrusted_host_cover_bits(
    q_sigs: float, p_open: float, m_full: int = 1 << sum(ref.LAYERS)
) -> tuple[float, float]:
    """Return (mean_load_bits, poisson_bits) for C = p_open * E_Poisson[p_FORS(X)]."""
    if q_sigs <= 0.0 or not 0.0 < p_open <= 1.0:
        raise ValueError("invalid q_sigs or p_open")
    lam = q_sigs / (p_open * m_full)
    log_p = math.log(p_open)
    mean_bits = -(log_p + log_p_fors(lam)) / math.log(2.0)
    poisson_bits = -(log_p + log_poisson_fors(lam)) / math.log(2.0)
    return mean_bits, poisson_bits


def evaluate_untrusted_host(
    label: str, q_sigs: int, i_max: int
) -> UntrustedHostPoint:
    m_full = 1 << sum(ref.LAYERS)
    p_min = untrusted_host_p_min(q_sigs, i_max)
    k_open = p_min * m_full
    lam = q_sigs / k_open
    mean_bits, poisson_bits = untrusted_host_cover_bits(q_sigs, p_min, m_full)
    return UntrustedHostPoint(
        label=label,
        q_sigs=q_sigs,
        i_max=i_max,
        p_min=p_min,
        k_open=k_open,
        lam=lam,
        mean_load_bits=mean_bits,
        poisson_bits=poisson_bits,
        grover_approx_bits=poisson_bits / 2.0,
        quantum_cover_bits=0.5 * poisson_bits - 1.0,
    )


def find_untrusted_host_cutoff(i_max: int, target_bits: float = 160.0) -> float:
    """Find Q where C(Q, p_min(Q, i_max)) crosses 2^-target_bits."""
    lo, hi = 1.0, 1e10
    for _ in range(90):
        mid = math.sqrt(lo * hi)
        _, bits = untrusted_host_cover_bits(mid, untrusted_host_p_min(mid, i_max))
        if bits > target_bits:
            lo = mid
        else:
            hi = mid
    return math.sqrt(lo * hi)


def untrusted_host_analysis() -> dict[str, object]:
    """Reproduce the untrusted-host i_max tripwire security and liveness tables."""
    q_auto = PROFILES[1].q_vanilla
    q_auto_bal = (9 * PROFILES[1].active_slots) // 10
    q_std_bal = (9 * PROFILES[0].active_slots) // 10
    m_auto = PROFILES[1].active_slots
    m_std = PROFILES[0].active_slots
    phi_std = 2.0 ** (-10)

    _, cal_bits = untrusted_host_cover_bits(q_auto, 1.0)
    automated_lifetime = [
        asdict(evaluate_untrusted_host("AUTOMATED_90pct", q_auto_bal, imax))
        for imax in (128, 256)
    ]

    thresholds = []
    for imax in (128, 256):
        q160 = find_untrusted_host_cutoff(imax, 160.0)
        _, bits_q_auto = untrusted_host_cover_bits(
            q_auto, untrusted_host_p_min(q_auto, imax)
        )
        _, bits_307200 = untrusted_host_cover_bits(
            307_200, untrusted_host_p_min(307_200, imax)
        )
        thresholds.append(
            {
                "i_max": imax,
                "q_160_bits": round(q160),
                "q_160_log2": math.log2(q160),
                "bits_at_q_auto": bits_q_auto,
                "bits_at_307200": bits_307200,
            }
        )

    automated_liveness = []
    for imax in (128, 256):
        per_sig_abort = 0.9**imax
        # Integrated expected aborts as fill rises linearly from 0 to 0.90: M * f^(i_max+1) / (i_max+1).
        lifetime_aborts = m_auto * (0.9 ** (imax + 1)) / (imax + 1)
        f_rot = ((2.0 ** (-20)) * (imax + 1) / m_auto) ** (1.0 / (imax + 1))
        automated_liveness.append(
            {
                "i_max": imax,
                "per_sig_abort_at_90pct_log2": math.log2(per_sig_abort),
                "lifetime_expected_aborts_at_90pct": lifetime_aborts,
                "max_fill_for_lifetime_2e_20": f_rot,
            }
        )

    # STANDARD liveness: worst-case at 90% fill (p = 0.1 * 2^-10) and integrated over 0..90%.
    p_std_90 = 0.1 * phi_std
    imax_std_const90 = math.ceil(
        math.log((2.0 ** (-20)) / q_std_bal) / math.log1p(-p_std_90)
    )

    def std_integrated_aborts(imax: int) -> float:
        return (m_std / (phi_std * (imax + 1))) * (
            (1.0 - p_std_90) ** (imax + 1) - (1.0 - phi_std) ** (imax + 1)
        )

    lo, hi = 1_000, 1_000_000
    while lo < hi:
        mid = (lo + hi) // 2
        if std_integrated_aborts(mid) <= 2.0 ** (-20):
            hi = mid
        else:
            lo = mid + 1
    imax_std_integrated = lo

    return {
        "calibration_p1_q_auto_bits": cal_bits,
        "automated_lifetime": automated_lifetime,
        "thresholds": thresholds,
        "liveness": {
            "automated_90pct": automated_liveness,
            "standard": {
                "empty_bitmap_abort_prob_128": (1.0 - phi_std) ** 128,
                "empty_bitmap_abort_prob_256": (1.0 - phi_std) ** 256,
                "live_imax_const_90pct": imax_std_const90,
                "live_imax_integrated_90pct": imax_std_integrated,
                "q307200_at_imax_const_90pct": asdict(
                    evaluate_untrusted_host(
                        "STANDARD_Q307200_const90", 307_200, imax_std_const90
                    )
                ),
                "q307200_at_imax_integrated_90pct": asdict(
                    evaluate_untrusted_host(
                        "STANDARD_Q307200_integrated90", 307_200, imax_std_integrated
                    )
                ),
            },
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", action="store_true", help="Emit all 240 points as JSON."
    )
    args = parser.parse_args()
    points = sweep()
    pieces = verifier_pieces()
    untrusted = untrusted_host_analysis()
    if args.json:
        print(
            json.dumps(
                {
                    "verifier_pieces": pieces,
                    "verifier_permutations": sum(pieces),
                    "points": [asdict(point) for point in points],
                    "untrusted_host": untrusted,
                },
                default=str,
                indent=2,
            )
        )
        return

    print(
        f"{sum(pieces)} verifier permutations per signature ({' + '.join(map(str, pieces))})"
    )
    print(
        "\n| Profile | Cover target | r_cap | R | Wipes | Max load | q_balanced | q_vanilla | Exact multiplier | Meets target |"
    )
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for point in points:
        print(
            f"| {point.profile} | {point.target_bits} | {point.r_cap} | {point.replicas} "
            f"| {point.wipes} | {point.max_load} | {point.q_balanced:,} | {point.q_vanilla:,} "
            f"| {point.multiplier} | {'yes' if point.meets_cover_target else 'no'} |"
        )

    print(
        f"\nUntrusted-host i_max calibration (p=1, Q=q_auto): "
        f"{untrusted['calibration_p1_q_auto_bits']:.2f} bits"
    )
    print(
        "\n| i_max | f_open min | k_open | lambda | Mean-load bits | Expected bits (Poisson) | Grover (half) | Quantum cover (-0.5 log2(4C)) |"
    )
    print("|---:|---:|---:|---:|---:|---:|---:|---:|")
    for row in untrusted["automated_lifetime"]:
        print(
            f"| {row['i_max']} | {row['p_min']:.4f} | {row['k_open']:.3e} | {row['lam']:.2f} "
            f"| {row['mean_load_bits']:.2f} | {row['poisson_bits']:.2f} "
            f"| {row['grover_approx_bits']:.2f} | {row['quantum_cover_bits']:.2f} |"
        )

    print("\n| i_max | 160-bit cutoff Q | log2(Q) | Bits at q_auto | Bits at Q=307,200 |")
    print("|---:|---:|---:|---:|---:|")
    for row in untrusted["thresholds"]:
        print(
            f"| {row['i_max']} | {row['q_160_bits']:,} | {row['q_160_log2']:.2f} "
            f"| {row['bits_at_q_auto']:.2f} | {row['bits_at_307200']:.2f} |"
        )

    std_live = untrusted["liveness"]["standard"]
    print(
        f"\nSTANDARD liveness: empty-bitmap abort prob = "
        f"{std_live['empty_bitmap_abort_prob_128']:.2%} (i_max=128), "
        f"{std_live['empty_bitmap_abort_prob_256']:.2%} (i_max=256); "
        f"live i_max = {std_live['live_imax_integrated_90pct']:,} (integrated 0..90%, "
        f"{std_live['q307200_at_imax_integrated_90pct']['poisson_bits']:.2f} bits at Q=307,200) / "
        f"{std_live['live_imax_const_90pct']:,} (constant 90%, "
        f"{std_live['q307200_at_imax_const_90pct']['poisson_bits']:.2f} bits at Q=307,200)"
    )


if __name__ == "__main__":
    main()
