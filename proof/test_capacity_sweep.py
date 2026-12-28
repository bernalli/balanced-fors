"""Check the exact capacity arithmetic and verifier shape."""

import json
import subprocess
import sys
import unittest
from fractions import Fraction
from functools import cache
from itertools import product
from pathlib import Path

PROOF_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROOF_DIR))

from capacity_sweep import (
    rotation_capacity,
    sweep,
    untrusted_host_analysis,
    untrusted_host_cover_bits,
    untrusted_host_p_min,
    verifier_pieces,
)
from verify_dspr_bound import balanced_fors_integration_table


class TestCapacitySweep(unittest.TestCase):
    def test_grid_is_complete(self):
        points = sweep()
        keys = {
            (p.profile, p.target_bits, p.r_cap, p.replicas, p.wipes) for p in points
        }
        self.assertEqual(len(points), 240)
        self.assertEqual(
            keys,
            set(
                product(
                    ("STANDARD", "AUTOMATED"),
                    (128, 160),
                    (1, 2, 3),
                    (1, 2, 4, 8, 16),
                    range(4),
                )
            ),
        )

    def test_published_baselines(self):
        reference = {
            (row.profile, row.mode): row for row in balanced_fors_integration_table()
        }
        index = {
            (p.profile, p.r_cap, p.wipes): p
            for p in sweep()
            if (p.target_bits, p.replicas) == (160, 1)
        }
        for profile in ("STANDARD", "AUTOMATED"):
            with self.subTest(profile=profile):
                point = index[profile, 1, 0]
                vanilla = reference[profile, "Vanilla stateless"].signatures
                balanced = reference[profile, "Balanced-FORS (r_cap=1)"].signatures
                self.assertEqual(point.q_vanilla, vanilla)
                self.assertEqual(point.q_balanced, balanced)
                self.assertEqual(point.multiplier, Fraction(balanced, vanilla))
                self.assertTrue(point.meets_cover_target)
            # Every Balanced-FORS row of the DSPR table must agree with the sweep.
            for mode, cap, wipes in (
                ("Balanced-FORS (r_cap=2)", 2, 0),
                ("Balanced-FORS (r_cap=1, 1 wipe)", 1, 1),
                ("Balanced-FORS (r_cap=1, 2 wipes)", 1, 2),
                ("Balanced-FORS (r_cap=1, 3 wipes)", 1, 3),
            ):
                with self.subTest(profile=profile, mode=mode):
                    row, point = reference[profile, mode], index[profile, cap, wipes]
                    self.assertEqual(row.wipes, wipes)
                    self.assertEqual(row.max_load, point.max_load)
                    self.assertEqual(row.signatures, point.q_balanced)

    def test_rotation_ceiling_matches_exhaustive_small_shards(self):
        @cache
        def placements(loads, cap, limit):
            if sum(load > 0 for load in loads) >= limit:
                return 0
            return max(
                1 + placements(loads[:i] + (load + 1,) + loads[i + 1 :], cap, limit)
                for i, load in enumerate(loads)
                if load < cap
            )

        for cap, limit in product((1, 2, 3), range(5)):
            with self.subTest(cap=cap, limit=limit):
                self.assertEqual(
                    rotation_capacity(limit, cap), placements((0,) * 4, cap, limit)
                )

    def test_per_shard_floor_and_wipe_scaling(self):
        index = {
            (p.profile, p.target_bits, p.r_cap, p.replicas, p.wipes): p for p in sweep()
        }
        for profile, cap, replicas, wipes in product(
            ("STANDARD", "AUTOMATED"), (1, 2, 3), (1, 16), range(4)
        ):
            # At cap 1, R=16 loses six slots on STANDARD and nine on AUTOMATED.
            full = {
                ("STANDARD", 1): 943_718,
                ("STANDARD", 16): 943_712,
                ("AUTOMATED", 1): 966_367_641,
                ("AUTOMATED", 16): 966_367_632,
            }[profile, replicas]
            point = index[profile, 128, cap, replicas, wipes]
            expected = (wipes + 1) * (cap * full - (cap - 1) * replicas)
            self.assertEqual(point.max_load, (wipes + 1) * cap)
            self.assertEqual(point.q_balanced, expected)
            self.assertEqual(point.multiplier, Fraction(expected, point.q_vanilla))

    def test_cover_target_boundaries(self):
        max_load = {
            ("STANDARD", 128): 8,
            ("STANDARD", 160): 2,
            ("AUTOMATED", 128): 5,
            ("AUTOMATED", 160): 1,
        }
        for point in sweep():
            exponent = 180 if point.profile == "STANDARD" else 170
            self.assertEqual(
                point.cover_ceiling, Fraction(point.max_load**17, 1 << exponent)
            )
            threshold = max_load[point.profile, point.target_bits]
            self.assertEqual(
                point.meets_cover_target, point.max_load <= threshold, point
            )

    def test_fixed_verifier_schedule(self):
        pieces = verifier_pieces()
        self.assertEqual(pieces, (191, 238, 238, 253))
        self.assertEqual(sum(pieces), 920)

    def test_cli_exports_exact_ratios(self):
        script = Path(__file__).with_name("capacity_sweep.py")
        report = json.loads(
            subprocess.check_output([sys.executable, str(script), "--json"])
        )
        self.assertEqual(report["verifier_permutations"], 920)
        self.assertEqual(len(report["points"]), 240)
        self.assertAlmostEqual(
            report["untrusted_host"]["calibration_p1_q_auto_bits"], 159.3522, places=3
        )
        for point in report["points"]:
            self.assertEqual(
                Fraction(point["multiplier"]),
                Fraction(point["q_balanced"], point["q_vanilla"]),
            )

    def test_untrusted_host_calibration_and_bounds(self):
        analysis = untrusted_host_analysis()
        self.assertAlmostEqual(
            analysis["calibration_p1_q_auto_bits"], 159.3522, places=3
        )
        by_imax = {row["i_max"]: row for row in analysis["automated_lifetime"]}
        self.assertAlmostEqual(by_imax[128]["p_min"], 0.1517, places=4)
        self.assertAlmostEqual(by_imax[128]["mean_load_bits"], 129.11, places=2)
        self.assertAlmostEqual(by_imax[128]["poisson_bits"], 113.77, places=2)
        self.assertAlmostEqual(by_imax[256]["p_min"], 0.0790, places=4)
        self.assertAlmostEqual(by_imax[256]["mean_load_bits"], 114.10, places=2)
        self.assertAlmostEqual(by_imax[256]["poisson_bits"], 103.97, places=2)

        cutoffs = {row["i_max"]: row for row in analysis["thresholds"]}
        self.assertAlmostEqual(cutoffs[128]["bits_at_q_auto"], 149.35, places=2)
        self.assertAlmostEqual(cutoffs[128]["bits_at_307200"], 173.14, places=2)
        self.assertAlmostEqual(cutoffs[256]["bits_at_q_auto"], 144.88, places=2)
        self.assertAlmostEqual(cutoffs[256]["bits_at_307200"], 171.52, places=2)
        self.assertTrue(6_200_000 < cutoffs[128]["q_160_bits"] < 6_300_000)
        self.assertTrue(3_700_000 < cutoffs[256]["q_160_bits"] < 3_750_000)
        self.assertAlmostEqual(cutoffs[128]["q_160_log2"], 22.58, places=2)
        self.assertAlmostEqual(cutoffs[256]["q_160_log2"], 21.83, places=2)

        # Liveness figures quoted in docs/security-note.md, section 3.
        live = {r["i_max"]: r for r in analysis["liveness"]["automated_90pct"]}
        self.assertAlmostEqual(live[128]["per_sig_abort_at_90pct_log2"], -19.46, 2)
        self.assertAlmostEqual(live[256]["per_sig_abort_at_90pct_log2"], -38.91, 2)
        self.assertAlmostEqual(live[128]["lifetime_expected_aborts_at_90pct"], 10.41, 2)
        self.assertAlmostEqual(
            live[256]["lifetime_expected_aborts_at_90pct"] / 7.27e-6, 1.0, places=2
        )
        self.assertAlmostEqual(live[128]["max_fill_for_lifetime_2e_20"], 0.7937, 4)
        self.assertAlmostEqual(live[256]["max_fill_for_lifetime_2e_20"], 0.8929, 4)
        std = analysis["liveness"]["standard"]
        self.assertAlmostEqual(std["empty_bitmap_abort_prob_128"], 0.8824, places=4)
        self.assertAlmostEqual(std["empty_bitmap_abort_prob_256"], 0.7787, places=4)
        self.assertEqual(std["live_imax_const_90pct"], 282_821)
        self.assertEqual(std["live_imax_integrated_90pct"], 228_524)
        self.assertAlmostEqual(
            std["q307200_at_imax_integrated_90pct"]["poisson_bits"], 127.66, places=2
        )
        self.assertAlmostEqual(
            std["q307200_at_imax_const_90pct"]["poisson_bits"], 124.72, places=2
        )

        with self.assertRaises(ValueError):
            untrusted_host_p_min(0, 128)
        with self.assertRaises(ValueError):
            untrusted_host_p_min(100, 0)
        with self.assertRaises(ValueError):
            untrusted_host_cover_bits(100, 0.0)
        with self.assertRaises(ValueError):
            untrusted_host_cover_bits(100, 1.1)


if __name__ == "__main__":
    unittest.main()
