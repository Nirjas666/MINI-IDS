"""Runs every event through the detectors and suppresses repeated alerts."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable

from . import config
from .events import Alert


class DetectionEngine:
    def __init__(
        self,
        detectors: Iterable,
        on_alert: Callable[[Alert], None],
        cooldown: float = config.TIME_WINDOW,
    ):
        self.detectors = list(detectors)
        self.on_alert = on_alert
        self.cooldown = cooldown
        self.events_seen = 0
        self.alert_counts: Counter[str] = Counter()
        self._last_alert: dict[tuple, float] = {}

    def process(self, event) -> None:
        self.events_seen += 1
        for detector in self.detectors:
            alert = detector.handle(event)
            if alert and not self._is_repeat(alert):
                self.alert_counts[alert.attack] += 1
                self.on_alert(alert)

    def _is_repeat(self, alert: Alert) -> bool:
        """True if the same attack was already reported within the cooldown."""
        key = (alert.attack, alert.src_ip, alert.dst_ip)
        last = self._last_alert.get(key)
        if last is not None and alert.timestamp - last < self.cooldown:
            return True
        # Drop expired entries so this dict cannot grow forever.
        self._last_alert = {
            k: t for k, t in self._last_alert.items() if alert.timestamp - t < self.cooldown
        }
        self._last_alert[key] = alert.timestamp
        return False
