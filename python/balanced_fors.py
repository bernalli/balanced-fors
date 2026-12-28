"""Single-writer occupancy tracking for the pinned leanSPHINCS signer."""

import math
from collections import OrderedDict
from dataclasses import dataclass, replace

import upstream_leansphincs as ref


class RotationRequiredError(RuntimeError):
    """The configured occupancy threshold has been reached."""


class OccupancyBitmap:
    def __init__(self, num_slots: int, bits_per_slot: int = 1):
        if num_slots <= 0 or bits_per_slot not in (1, 2):
            raise ValueError("invalid bitmap dimensions")
        self.num_slots = num_slots
        self.bits_per_slot = bits_per_slot
        self._mask = (1 << bits_per_slot) - 1
        self._data = bytearray((num_slots * bits_per_slot + 7) // 8)
        self.used_slots = self.total_count = 0

    def get(self, slot: int) -> int:
        if not 0 <= slot < self.num_slots:
            raise IndexError(slot)
        offset, shift = divmod(slot * self.bits_per_slot, 8)
        return (self._data[offset] >> shift) & self._mask

    def increment(self, slot: int) -> int:
        old = self.get(slot)
        if old == self._mask:
            raise OverflowError("packed counter full")
        offset, shift = divmod(slot * self.bits_per_slot, 8)
        self._data[offset] += 1 << shift
        self.used_slots += old == 0
        self.total_count += 1
        return old + 1

    @property
    def fill_ratio(self) -> float:
        return self.used_slots / self.num_slots

    @property
    def byte_size(self) -> int:
        return len(self._data)

    def to_bytes(self) -> bytes:
        return bytes(self._data)

    @classmethod
    def from_bytes(cls, data: bytes, num_slots: int, bits_per_slot: int = 1):
        result = cls(num_slots, bits_per_slot)
        tail = num_slots * bits_per_slot % 8
        if len(data) != result.byte_size or (tail and data[-1] >> tail):
            raise ValueError("invalid bitmap length or padding")
        result._data[:] = data
        # Count packed fields in bulk, including counters containing both bits.
        if bits_per_slot == 1:
            result.used_slots = result.total_count = sum(map(int.bit_count, data))
        else:
            for start in range(0, len(data), 65536):
                chunk = data[start : start + 65536]
                mask = int.from_bytes(b"\x55" * len(chunk), "little")
                word = int.from_bytes(chunk, "little")
                lo, hi = word & mask, (word >> 1) & mask
                result.used_slots += (lo | hi).bit_count()
                result.total_count += lo.bit_count() + 2 * hi.bit_count()
        return result

    def reset(self):
        self._data = bytearray(self.byte_size)
        self.used_slots = self.total_count = 0


@dataclass(frozen=True)
class SignResult:
    signature: bytes
    randomizer: bytes
    index: int
    local_slot: int
    grinding_attempts: int
    cache_hit: bool


class BalancedForsSigner:
    def __init__(
        self,
        pk,
        sk,
        *,
        r_cap=1,
        max_fill_ratio=0.90,
        num_replicas=1,
        replica_id=0,
        lru_capacity=4096,
        verify_before_release=True,
    ):
        _, p, _, root, b, _, _ = sk
        if b not in (ref.STANDARD, ref.AUTOMATED) or pk != p + root:
            raise ValueError("invalid profile or public key")
        if r_cap not in (1, 2) or not 0 < max_fill_ratio <= 1 or lru_capacity < 0:
            raise ValueError("invalid occupancy or cache settings")
        active = 1 << (b + 10)
        max_replicas = 1 << (b - 4)  # s <= 6 (STANDARD) / s <= 16 (AUTOMATED) keeps g <= 20
        if (
            not 1 <= num_replicas <= max_replicas
            or num_replicas & (num_replicas - 1)
            or not 0 <= replica_id < num_replicas
        ):
            raise ValueError("invalid shard")
        self.pk, self.sk = pk, sk
        self.r_cap, self.max_fill_ratio = r_cap, max_fill_ratio
        self.num_replicas, self.replica_id = num_replicas, replica_id
        self.shard_size = active // num_replicas
        self.shard_start = self.shard_size * replica_id
        self.shard_end = self.shard_start + self.shard_size
        self.bitmap = OccupancyBitmap(self.shard_size, r_cap)
        self.verify_before_release = verify_before_release
        self.lru_capacity = lru_capacity
        self._cache: OrderedDict[bytes, SignResult] = OrderedDict()

    def select_randomizer(
        self, m: bytes, max_attempts: int = ref.ATTEMPTS
    ) -> tuple[bytes, int, list[int], int]:
        if len(m) != ref.MSG_LEN:
            raise ValueError("expected 40 bytes")
        if max_attempts < 0:
            raise ValueError("max_attempts must be non-negative")
        if max_attempts > ref.ATTEMPTS:
            raise ValueError("max_attempts exceeds 2**32")
        _, p, prf, root, *_ = self.sk
        prefix = prf + p + ref.FRAME + m  # 112 B
        for i in range(max_attempts):
            r = ref.keccak256(prefix + ref.be32(i))[: ref.N]
            index, indices = ref.digest(r, p, root, m)
            if (
                self.shard_start <= index < self.shard_end
                and self.bitmap.get(index - self.shard_start) < self.r_cap
            ):
                return r, index, indices, i + 1
        raise RuntimeError("randomizer search exhausted")

    def _build(self, r, index, indices):
        seed, p, _, _, b, kept, surrogates = self.sk
        value, fors = ref.fors_sign(p, seed, *ref.position(index, 0), indices)
        sig = bytearray(r + fors)
        for layer, height in enumerate(ref.LAYERS):
            tree, leaf = ref.position(index, layer)
            wots = ref.wots_sign(p, seed, layer, tree, leaf, value)
            if wots is None:
                raise RuntimeError("WOTS+C search exhausted")
            sig.extend(wots)
            if layer < 2:
                levels = ref.merkle(
                    [ref.wots_pk(p, seed, layer, tree, j) for j in range(1 << height)],
                    ref.tree_node(p, layer, tree),
                )
                value = levels[-1][0]
            else:
                levels, height = kept, b
            for z in range(height):
                sig.extend(levels[z][(leaf >> z) ^ 1])
        sig.extend(b"".join(surrogates))
        return bytes(sig)

    def _request(self, m: bytes, full: bool) -> SignResult:
        if len(m) != ref.MSG_LEN:
            raise ValueError("expected 40 bytes")
        cached = self._cache.get(m)
        if cached:
            self._cache.move_to_end(m)
            result = replace(cached, grinding_attempts=0, cache_hit=True)
            if not full or result.signature:
                return result
            # Complete a reservation made by allocate_slot_only.
            _, indices = ref.digest(result.randomizer, self.sk[1], self.sk[3], m)
        else:
            limit = math.floor(self.max_fill_ratio * self.shard_size)
            if self.bitmap.used_slots >= limit:
                raise RotationRequiredError("rotate key before signing")
            r, index, indices, attempts = self.select_randomizer(m)
            result = SignResult(
                b"", r, index, index - self.shard_start, attempts, False
            )
        if full:
            sig = self._build(result.randomizer, result.index, indices)
            if self.verify_before_release and not ref.verify(self.pk, m, sig):
                raise RuntimeError("signature verification failed")
            result = replace(result, signature=sig)
        if not cached:
            self.bitmap.increment(result.local_slot)
        self._cache[m] = result
        if len(self._cache) > self.lru_capacity:
            self._cache.popitem(last=False)
        return result

    def sign(self, m: bytes) -> SignResult:
        return self._request(m, True)

    def allocate_slot_only(self, m: bytes) -> tuple[bytes, int, int, bool]:
        result = self._request(m, False)
        return (
            result.randomizer,
            result.index,
            result.grinding_attempts,
            result.cache_hit,
        )
