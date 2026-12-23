"""Unit tests for the Lean 2019 DSPR bound verifier and Balanced-FORS integration."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

PROOF_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROOF_DIR))

import verify_dspr_bound as dspr


class TestDsprLeanHypotheses(unittest.TestCase):
    def test_valid_schemes_satisfy_all_lean_premises(self) -> None:
        report = dspr.run_all()
        checks = {row["name"]: row for row in report["scheme_checks"]}
        for name in (
            "SHRINCS-0.2.0",
            "Balanced-FORS / leanSPHINCS STANDARD (b=10)",
            "Balanced-FORS / leanSPHINCS AUTOMATED (b=20)",
        ):
            row = checks[name]
            self.assertTrue(row["hypotheses_hold"], row)
            self.assertEqual(row["failures"], ())

        std = checks["Balanced-FORS / leanSPHINCS STANDARD (b=10)"]
        auto = checks["Balanced-FORS / leanSPHINCS AUTOMATED (b=20)"]
        # Quantum SM-DSPR reaches 2^((160-5)/2) = 2^77.50 regardless of target count.
        self.assertAlmostEqual(std["quantum_with_theorem_log2"], 77.50, places=2)
        self.assertAlmostEqual(auto["quantum_with_theorem_log2"], 77.50, places=2)
        # Eliminated union-bound losses: log2(17 * 2^30)/2 = 17.0437 and log2(17 * 2^40)/2 = 22.0437.
        self.assertAlmostEqual(std["quantum_bits_recovered"], 17.0437, places=3)
        self.assertAlmostEqual(auto["quantum_bits_recovered"], 22.0437, places=3)

    def test_negative_hypothesis_violations_rejected(self) -> None:
        cases = [
            (
                "small_N",
                dspr.SchemeDsprParams("bad-N", 4, 160, 160, True, 16),
                "32 <= card Y",
            ),
            (
                "short_seed",
                dspr.SchemeDsprParams("bad-S", 160, 128, 160, True, 16),
                "card Y <= card S",
            ),
            (
                "short_message",
                dspr.SchemeDsprParams("bad-D", 160, 160, 159, True, 16),
                "card Y <= D.card",
            ),
            (
                "repeated_tweaks",
                dspr.SchemeDsprParams("bad-T", 160, 160, 160, False, 16),
                "pairwise distinct",
            ),
            (
                "zero_targets",
                dspr.SchemeDsprParams("bad-cnt", 160, 160, 160, True, 0),
                "positive",
            ),
        ]
        for label, params, expected in cases:
            with self.subTest(label=label):
                res = dspr.check_lean_dspr_hypotheses(params)
                self.assertFalse(res.hypotheses_hold)
                self.assertTrue(any(expected in msg for msg in res.failures), res.failures)


class TestDsprBoundsAndWitnesses(unittest.TestCase):
    def test_classical_dp_holds_for_small_n(self) -> None:
        for n in (32, 64, 128, 256):
            with self.subTest(n=n):
                out = dspr.verify_classical_dp_bound(n)
                self.assertTrue(out["zero_below_0_3_N"])
                self.assertLessEqual(out["max_excess_over_theorem"], 1e-12)
                self.assertGreater(out["first_positive_q_plus_1_fraction"], 0.30)

        with self.assertRaises(ValueError):
            dspr.verify_classical_dp_bound(16)

    def test_quantum_step3_constants_and_n32_threshold(self) -> None:
        res = dspr.verify_quantum_step3_constants()
        self.assertTrue(res["lone_le_3_8_for_N_ge_32"])
        self.assertTrue(res["lone_gt_3_8_for_N_16"])
        self.assertGreater(res["sm_dspr_max_coeff"], 31.9)
        self.assertLessEqual(res["sm_dspr_max_coeff"], 32.0 + 1e-9)
        self.assertAlmostEqual(res["dm_dspr_exact_coeff"], 16.0, places=6)

    def test_hypothesis_drop_witnesses_show_zero_query_advantage(self) -> None:
        wd = dspr.hypothesis_drop_witnesses(1024)
        self.assertGreater(wd["short_messages_zero_query_adv"], 0.20)
        self.assertGreater(wd["repeated_tweak_10_targets_adv"], 0.98)

    def test_shrincs_kudinov_crosscheck_matches_appendix_h(self) -> None:
        sc = dspr.shrincs_kudinov_crosscheck()
        self.assertAlmostEqual(sc["published_conjecture_classical"], 121.47, places=2)
        self.assertAlmostEqual(sc["published_conjecture_quantum"], 58.02, places=2)
        self.assertAlmostEqual(sc["with_lean_theorem_classical"], 121.49, places=2)
        self.assertAlmostEqual(sc["with_lean_theorem_quantum"], 58.02, places=2)
        self.assertAlmostEqual(sc["with_lemma_4_1_classical"], 120.47, places=2)
        self.assertAlmostEqual(sc["with_lemma_4_1_quantum"], 56.25, places=2)
        self.assertAlmostEqual(sc["naive_union_bound_quantum"], 30.84, places=2)


class TestBalancedForsIntegration(unittest.TestCase):
    def test_cover_bounds_match_security_note(self) -> None:
        rows = {(r.profile, r.mode): r for r in dspr.balanced_fors_integration_table()}
        # Exact values from docs/security-note.md Lemmas 3 & 4
        self.assertAlmostEqual(
            rows[("STANDARD", "Balanced-FORS (r_cap=1)")].cover_classical_bits, 180.00, places=2
        )
        self.assertAlmostEqual(
            rows[("AUTOMATED", "Balanced-FORS (r_cap=1)")].cover_classical_bits, 170.00, places=2
        )
        self.assertAlmostEqual(
            rows[("STANDARD", "Balanced-FORS (r_cap=2)")].cover_classical_bits, 163.01, places=2
        )
        self.assertAlmostEqual(
            rows[("AUTOMATED", "Balanced-FORS (r_cap=2)")].cover_classical_bits, 153.01, places=2
        )
        self.assertAlmostEqual(
            rows[("STANDARD", "Balanced-FORS (r_cap=1, 3 wipes)")].cover_classical_bits,
            146.04,
            places=2,
        )
        self.assertAlmostEqual(
            rows[("AUTOMATED", "Balanced-FORS (r_cap=1, 3 wipes)")].cover_classical_bits,
            136.04,
            places=2,
        )
        # Balanced-FORS r_cap=1 strictly improves cover over vanilla while signing 7.22x / 28.44x more
        self.assertGreater(
            rows[("STANDARD", "Balanced-FORS (r_cap=1)")].cover_classical_bits,
            rows[("STANDARD", "Vanilla stateless")].cover_classical_bits,
        )
        self.assertGreater(
            rows[("AUTOMATED", "Balanced-FORS (r_cap=1)")].cover_classical_bits,
            rows[("AUTOMATED", "Vanilla stateless")].cover_classical_bits,
        )

    def test_randomizer_min_entropy_boundaries(self) -> None:
        self.assertGreaterEqual(dspr.effective_r_min_entropy(10, 6, 0.90), 140.0)
        self.assertGreaterEqual(dspr.effective_r_min_entropy(20, 16, 0.90), 140.0)
        with self.assertRaises(ValueError):
            dspr.effective_r_min_entropy(15, 0)
        with self.assertRaises(ValueError):
            dspr.effective_r_min_entropy(10, 0, 1.0)

    def test_cli_json_output(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PROOF_DIR / "verify_dspr_bound.py"), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertIn("scheme_checks", data)
        self.assertIn("balanced_fors_table", data)
        self.assertEqual(len(data["scheme_checks"]), 3)
        self.assertEqual(len(data["balanced_fors_table"]), 12)


if __name__ == "__main__":
    unittest.main()
