"""Sweep the 90% rotation ceiling and the classical FORS cover bound."""

import argparse
import json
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", action="store_true", help="Emit all 240 points as JSON."
    )
    args = parser.parse_args()
    points = sweep()
    pieces = verifier_pieces()
    if args.json:
        print(
            json.dumps(
                {
                    "verifier_pieces": pieces,
                    "verifier_permutations": sum(pieces),
                    "points": [asdict(point) for point in points],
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


if __name__ == "__main__":
    main()
