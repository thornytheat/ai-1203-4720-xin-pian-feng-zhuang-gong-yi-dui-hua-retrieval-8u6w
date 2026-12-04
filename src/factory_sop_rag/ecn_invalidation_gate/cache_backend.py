from __future__ import annotations

import threading
from collections import OrderedDict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from factory_sop_rag.ecn_invalidation_gate.contracts import (
        PipelineCacheKey,
        SearchResult,
    )


class SharedPolicyCacheBackend:
    """Process-wide LRU cache shared across policy versions.

    Cache slots are keyed by (engineer, fab line, query fingerprint) only. The
    fully-qualified :class:`PipelineCacheKey` (which embeds code version, config
    hash, clearance epoch, ECN epoch and upstream digest) is stored inside each
    slot, so a query landing after a policy switch finds the previous entry and
    reports ``INVALIDATED_STALE`` with the exact diff reason, instead of a cold
    ``MISS`` that would hide the version boundary.

    Access is guarded by a re-entrant lock because the HTTP server runs queries
    on a thread pool while releases are being published concurrently.
    """

    def __init__(self, max_entries: int = 512) -> None:
        self.max_entries = max(8, int(max_entries))
        self.slots: "OrderedDict[str, tuple[PipelineCacheKey, SearchResult, float]]" = OrderedDict()
        self._lock = threading.RLock()

    def get(self, slot_id: str) -> "tuple[PipelineCacheKey, SearchResult, float] | None":
        with self._lock:
            return self.slots.get(slot_id)

    def pop(self, slot_id: str) -> "tuple[PipelineCacheKey, SearchResult, float] | None":
        with self._lock:
            return self.slots.pop(slot_id, None)

    def move_to_end(self, slot_id: str) -> None:
        with self._lock:
            self.slots.move_to_end(slot_id)

    def put(
        self,
        slot_id: str,
        entry: "tuple[PipelineCacheKey, SearchResult, float]",
    ) -> None:
        with self._lock:
            self.slots[slot_id] = entry
            self.slots.move_to_end(slot_id)
            while len(self.slots) > self.max_entries:
                self.slots.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self.slots.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self.slots)
