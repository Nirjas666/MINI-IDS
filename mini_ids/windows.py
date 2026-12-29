"""Sliding-window building blocks shared by the detectors."""

from __future__ import annotations

from collections import deque
from collections.abc import Hashable


class SlidingCounter:
    """Counts events per key over the last `window` seconds."""

    def __init__(self, window: float):
        self.window = window
        self._events: dict[Hashable, deque[float]] = {}
        self._last_cleanup = 0.0

    def add(self, key: Hashable, now: float) -> int:
        """Record an event and return how many are in the window for this key."""
        self._cleanup(now)
        times = self._events.setdefault(key, deque())
        times.append(now)
        while times[0] < now - self.window:
            times.popleft()
        return len(times)

    def _cleanup(self, now: float) -> None:
        """Once per window, forget idle keys so memory use stays bounded."""
        if now - self._last_cleanup < self.window:
            return
        self._last_cleanup = now
        cutoff = now - self.window
        self._events = {k: t for k, t in self._events.items() if t[-1] >= cutoff}


class SlidingDistinctCounter:
    """Counts distinct values per key over the last `window` seconds."""

    def __init__(self, window: float):
        self.window = window
        # key -> {value: last seen}, with the oldest value first
        self._seen: dict[Hashable, dict[Hashable, float]] = {}
        self._last_cleanup = 0.0

    def add(self, key: Hashable, value: Hashable, now: float) -> int:
        """Record a value and return how many distinct ones are in the window."""
        self._cleanup(now)
        values = self._seen.setdefault(key, {})
        values.pop(value, None)  # re-insert at the end to keep oldest-first order
        values[value] = now
        while True:
            oldest = next(iter(values))
            if values[oldest] >= now - self.window:
                return len(values)
            del values[oldest]

    def _cleanup(self, now: float) -> None:
        if now - self._last_cleanup < self.window:
            return
        self._last_cleanup = now
        cutoff = now - self.window
        self._seen = {
            k: v for k, v in self._seen.items() if next(reversed(v.values())) >= cutoff
        }
