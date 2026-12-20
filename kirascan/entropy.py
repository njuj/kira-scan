"""Shannon entropy — the cheapest signal that a blob is packed or encrypted."""

from __future__ import annotations

import math
from collections import Counter

BLOCK = 1 << 16


def shannon(data: bytes) -> float:
    """Return entropy in bits per byte (0.0 = constant, 8.0 = uniformly random)."""
    return _entropy(Counter(data).values(), len(data))


def _entropy(counts, n: int) -> float:
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in counts if c)


class ByteCounts:
    """Byte counts of `data` per 64 KB block, counted once and on demand.

    A range costs at most two partial blocks plus 256 additions per whole block, so a forged section
    table that points 96 sections at the same bytes cannot make the file be counted 96 times."""

    def __init__(self, data: bytes):
        self.data = data
        self._blocks: dict[int, list[int]] = {}

    def _block(self, i: int) -> list[int]:
        b = self._blocks.get(i)
        if b is None:
            b = self._blocks[i] = self._count(i * BLOCK, (i + 1) * BLOCK)
        return b

    def _count(self, start: int, end: int) -> list[int]:
        counts = [0] * 256
        for byte, n in Counter(self.data[start:end]).items():
            counts[byte] = n
        return counts

    def counts(self, start: int = 0, end: int | None = None) -> tuple[list[int], int]:
        """(count of each byte value, length) for data[start:end], clamped to the data like a slice."""
        n = len(self.data)
        start, end = max(0, min(start, n)), max(0, min(n if end is None else end, n))
        if end <= start:
            return [0] * 256, 0
        first, last = -(-start // BLOCK), end // BLOCK          # whole blocks: [first, last)
        if first >= last:
            return self._count(start, end), end - start
        total = [0] * 256
        for part in [self._count(start, first * BLOCK), self._count(last * BLOCK, end)] + \
                [self._block(i) for i in range(first, last)]:
            total = [a + b for a, b in zip(total, part)]
        return total, end - start

    def entropy(self, start: int = 0, end: int | None = None) -> float:
        counts, n = self.counts(start, end)
        return _entropy(counts, n)
