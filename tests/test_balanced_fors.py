import hashlib
import json
import sys
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import upstream_leansphincs as ref
from balanced_fors import (
    BalancedForsSigner,
    OccupancyBitmap,
    RotationRequiredError,
)

VECTORS = json.loads((ROOT / "tests/fixtures/real_vectors.json").read_text())


def message(i):
    return i.to_bytes(40, "big")


def allocation_signer(**kwargs):
    # Allocation uses only P, root, profile and PRF. No hypertree is needed.
    sk = (bytes(32), bytes(20), bytes(32), bytes(20), ref.AUTOMATED, [], [])
    return BalancedForsSigner(bytes(40), sk, **kwargs)


def decode(row):
    return tuple(bytes.fromhex(row[k]) for k in ("pk", "m", "sig"))


class Compatibility(unittest.TestCase):
    def test_pinned_source(self):
        data = (ROOT / "python/upstream_leansphincs.py").read_bytes()
        self.assertEqual(
            hashlib.sha256(data).hexdigest(),
            "b80cd4b8a990767db7bfa9fcf3c1fdc6f36070d5d39475e4860624407c115fa6",
        )

    def test_vectors(self):
        self.assertEqual(len(VECTORS), 6)
        self.assertEqual(len({v["m"] for v in VECTORS}), 6)
        self.assertEqual(
            {v["replica_id"] for v in VECTORS if v["num_replicas"] == 4}, set(range(4))
        )
        for row in VECTORS:
            with self.subTest(index=row["index"]):
                pk, m, sig = decode(row)
                self.assertEqual(len(sig), 6772)
                self.assertTrue(ref.verify(pk, m, sig))
                index, _ = ref.digest(sig[:20], pk[:20], pk[20:], m)
                self.assertEqual(index, row["index"])
                self.assertEqual(
                    index // ((1 << 20) // row["num_replicas"]), row["replica_id"]
                )

    def test_bit_flips(self):
        for i in range(3):
            args = list(decode(VECTORS[0]))
            args[i] = bytes([args[i][0] ^ 1]) + args[i][1:]
            self.assertFalse(ref.verify(*args))

    def test_sign_retries(self):
        pk, m, sig = decode(VECTORS[1])
        derived = ref.shake256(
            ref.TAG
            + bytes(8)
            + bytes([ref.STANDARD])
            + ref.adrs(0, 0, ref.KEYS)
            + bytes(32),
            52,
        )
        sk = (bytes(32), pk[:20], derived[20:], pk[20:], ref.STANDARD, [], [])
        signer = BalancedForsSigner(pk, sk, max_fill_ratio=2**-20)
        # Reuse the expensive tree output only. Selection and verification are real.
        with patch.object(signer, "_build", return_value=sig) as build:
            first = signer.sign(m)
            self.assertEqual(first.grinding_attempts, VECTORS[1]["grinding_attempts"])
            self.assertEqual(first.randomizer, sig[:20])
            self.assertEqual(first.index, VECTORS[1]["index"])
            for _ in range(4):
                retry = signer.sign(m)
                self.assertTrue(retry.cache_hit)
                self.assertEqual(retry.grinding_attempts, 0)
                self.assertEqual(retry.randomizer, first.randomizer)
                self.assertEqual(retry.index, first.index)
                self.assertEqual(retry.signature, sig)
            build.assert_called_once()
        self.assertEqual(signer.bitmap.total_count, 1)
        with self.assertRaises(RotationRequiredError):
            signer.sign(message(99))


class Allocation(unittest.TestCase):
    def test_bitmap(self):
        for bits in (1, 2):
            bitmap = OccupancyBitmap(11, bits)
            for i in (0, 4, 7, 8, 10):
                for _ in range((1 << bits) - 1):
                    bitmap.increment(i)
                with self.assertRaises(OverflowError):
                    bitmap.increment(i)
            restored = OccupancyBitmap.from_bytes(bitmap.to_bytes(), 11, bits)
            self.assertEqual(restored.used_slots, 5)
            self.assertEqual(restored.total_count, 5 * ((1 << bits) - 1))
            self.assertEqual(restored.get(9), 0)
            self.assertEqual(restored.get(10), (1 << bits) - 1)
            self.assertEqual(restored.byte_size, (11 * bits + 7) // 8)
            with self.assertRaises(IndexError):
                restored.get(-1)
            with self.assertRaises(IndexError):
                restored.increment(11)
            restored.reset()
            self.assertEqual(restored.total_count, 0)
            self.assertEqual(restored.fill_ratio, 0)
        with self.assertRaises(ValueError):
            OccupancyBitmap.from_bytes(b"\x80", 2)

    def test_zero_collisions(self):
        signer = allocation_signer()
        self.assertEqual(signer.bitmap.byte_size, 128 << 20)
        tracked, vanilla = Counter(), Counter()
        # Include known duplicates for both upstream R0 (749, 16220) and per-attempt R_0 (14777, 19183).
        max_attempts = 0
        for i in [*range(4997), 16220, 14777, 19183]:
            m = message(i)
            r = ref.keccak256(bytes(52) + ref.FRAME + m)[:20]
            vanilla[ref.digest(r, bytes(20), bytes(20), m)[0]] += 1
            _, idx, attempts, _ = signer.allocate_slot_only(m)
            tracked[idx] += 1
            max_attempts = max(max_attempts, attempts)
        self.assertEqual(max(tracked.values()), 1)
        self.assertEqual(signer.bitmap.used_slots, 5000)
        self.assertGreaterEqual(max(vanilla.values()), 2)
        self.assertGreaterEqual(max_attempts, 2)

    def test_shards(self):
        for replicas in (4, 16):
            seen = set()
            for rid in range(replicas):
                signer = allocation_signer(num_replicas=replicas, replica_id=rid)
                for i in range(6):
                    _, index, _, hit = signer.allocate_slot_only(message(i))
                    self.assertFalse(hit)
                    self.assertLess(ref.position(index, 2)[1], 1 << ref.AUTOMATED)
                    self.assertEqual(index // signer.shard_size, rid)
                    self.assertNotIn(index, seen)
                    seen.add(index)

    def test_rotation_simulation(self):
        signer = allocation_signer(r_cap=2, max_fill_ratio=2**-30, lru_capacity=0)
        counts = Counter()
        for _ in range(2):
            counts[signer.allocate_slot_only(message(0))[1]] += 1
            with self.assertRaises(RotationRequiredError):
                signer.allocate_slot_only(message(1))
            signer.bitmap.reset()
        self.assertEqual(max(counts.values()), 2)

    def test_two_use_cap_and_eviction(self):
        signer = allocation_signer(r_cap=2, lru_capacity=1)
        first = signer.allocate_slot_only(message(14777))
        self.assertEqual(
            signer.allocate_slot_only(message(14777)), (*first[:2], 0, True)
        )
        self.assertEqual(signer.allocate_slot_only(message(19183))[1], first[1])
        self.assertNotEqual(signer.allocate_slot_only(message(14777))[1], first[1])
        self.assertEqual(signer.bitmap.get(first[1]), 2)

    def test_per_attempt_prf_derivation(self):
        signer = allocation_signer()
        m = message(14777)
        r0, idx0, _, attempts0 = signer.select_randomizer(m)
        expected_r0 = ref.keccak256(bytes(52) + ref.FRAME + m + ref.be32(0))[:20]
        self.assertEqual(r0, expected_r0)
        self.assertEqual(attempts0, 1)
        signer.bitmap.increment(idx0)
        r1, idx1, _, attempts1 = signer.select_randomizer(m)
        expected_r1 = ref.keccak256(bytes(52) + ref.FRAME + m + ref.be32(1))[:20]
        self.assertEqual(r1, expected_r1)
        self.assertEqual(attempts1, 2)
        self.assertNotEqual(idx1, idx0)
        # Exhaustion exactly at the cap: one attempt only reaches the full slot.
        with self.assertRaises(RuntimeError):
            signer.select_randomizer(m, 1)
        # The 2**32 boundary itself is accepted.
        self.assertEqual(signer.select_randomizer(m, ref.ATTEMPTS)[3], 2)

    def test_nonzero_shard_uses_local_slot(self):
        signer = allocation_signer(num_replicas=4, replica_id=3)
        self.assertEqual(signer.shard_start, 3 << 28)
        m = message(0)
        r, index, _, attempts = signer.select_randomizer(m)
        self.assertTrue(signer.shard_start <= index < signer.shard_end)
        signer.bitmap.increment(index - signer.shard_start)
        r2, index2, _, attempts2 = signer.select_randomizer(m)
        self.assertNotEqual(index2, index)
        self.assertNotEqual(r2, r)
        self.assertGreater(attempts2, attempts)
        self.assertTrue(signer.shard_start <= index2 < signer.shard_end)
        _, index3, _, _ = signer.allocate_slot_only(m)
        self.assertEqual(index3, index2)
        self.assertEqual(signer.bitmap.get(index2 - signer.shard_start), 1)
        self.assertEqual(signer.bitmap.used_slots, 2)

    def test_fail_closed(self):
        signer = allocation_signer(num_replicas=16)
        with self.assertRaises(ValueError):
            signer.sign(b"")
        with self.assertRaises(ValueError):
            signer.select_randomizer(message(0), ref.ATTEMPTS + 1)
        with self.assertRaises(ValueError):
            signer.select_randomizer(message(0), -1)
        with self.assertRaises(RuntimeError):
            signer.select_randomizer(message(0), 0)
        with (
            patch.object(signer, "_build", return_value=b"bad"),
            self.assertRaises(RuntimeError),
        ):
            signer.sign(message(0))
        self.assertEqual(signer.bitmap.total_count, 0)
        with self.assertRaises(ValueError):
            allocation_signer(num_replicas=3)
        # The shard count must satisfy Lemma 1 (s <= 6 STANDARD, s <= 16 AUTOMATED).
        with self.assertRaises(ValueError):
            allocation_signer(num_replicas=1 << 17)
        # Exact floor(0.9 * shard_size) cap (943,718 on STANDARD R=1, no off-by-one).
        std_signer = BalancedForsSigner(
            bytes(40),
            (bytes(32), bytes(20), bytes(32), bytes(20), ref.STANDARD, [], []),
            max_fill_ratio=0.90,
        )
        std_signer.bitmap.used_slots = 943_718
        with self.assertRaises(RotationRequiredError):
            std_signer.allocate_slot_only(message(0))


if __name__ == "__main__":
    unittest.main()
