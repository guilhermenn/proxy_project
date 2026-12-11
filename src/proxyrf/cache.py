"""Cache de decisões com substituição LRU e estatísticas."""
from __future__ import annotations

from collections import OrderedDict
from typing import Any


class LRUCache:
    def __init__(self, capacity: int = 10000):
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self._d: OrderedDict[str, Any] = OrderedDict()
        self.hits = self.misses = self.evictions = self.inserts = 0

    def get(self, key: str, default=None):
        d = self._d
        if key in d:
            d.move_to_end(key)
            self.hits += 1
            return d[key]
        self.misses += 1
        return default

    def peek(self, key: str, default=None):
        """Consulta sem alterar a ordem nem as estatísticas."""
        return self._d.get(key, default)

    def put(self, key: str, value) -> None:
        d = self._d
        if key in d:
            d.move_to_end(key)
            d[key] = value
            return
        d[key] = value
        self.inserts += 1
        if len(d) > self.capacity:
            d.popitem(last=False)
            self.evictions += 1

    def __contains__(self, key: str) -> bool:
        return key in self._d

    def __len__(self) -> int:
        return len(self._d)

    def clear(self) -> None:
        self._d.clear()

    def reset_stats(self) -> None:
        self.hits = self.misses = self.evictions = self.inserts = 0

    def stats(self) -> dict:
        total = self.hits + self.misses
        return {"size": len(self._d), "capacity": self.capacity, "hits": self.hits, "misses": self.misses,
                "evictions": self.evictions, "inserts": self.inserts,
                "hit_ratio": (self.hits / total) if total else 0.0}
