"""Detectors: each one looks for a single kind of attack.

A detector has a `handle(event)` method that returns an Alert or None. To add a
new one, write a class with that method and list it in `network_detectors()`.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from . import config
from .events import Alert, LoginFailure, PacketEvent
from .windows import SlidingCounter, SlidingDistinctCounter


class PortScanDetector:
    """One source probing many different ports on the same host.

    Only packets that could be probes are counted. Replies are ignored, because
    a busy server answers many client ports and would look like a scanner.
    """

    def __init__(self, threshold=config.PORT_SCAN_PORT_COUNT, window=config.TIME_WINDOW):
        self.threshold = threshold
        self.window = window
        self._ports = SlidingDistinctCounter(window)

    @staticmethod
    def _is_probe(event: PacketEvent) -> bool:
        if event.protocol == "TCP":
            # SYN, FIN, NULL and XMAS scans all lack ACK. RST is a refusal, not a probe.
            return "A" not in event.flags and "R" not in event.flags
        if event.protocol == "UDP":
            # Replies come from a service port, such as 53 for DNS.
            return event.src_port >= 1024
        return False

    def handle(self, event: PacketEvent) -> Alert | None:
        if not self._is_probe(event):
            return None
        count = self._ports.add((event.src_ip, event.dst_ip), event.dst_port, event.timestamp)
        if count < self.threshold:
            return None
        return Alert(
            event.timestamp, "Port Scan", "MEDIUM", event.src_ip, event.dst_ip,
            f"{event.src_ip} probed {count} ports on {event.dst_ip} within {self.window}s",
        )


class SynFloodDetector:
    """One service receiving a burst of connection requests.

    Counts per destination, so floods from spoofed or many sources are caught too.
    """

    def __init__(self, threshold=config.SYN_FLOOD_COUNT, window=config.TIME_WINDOW):
        self.threshold = threshold
        self.window = window
        self._syns = SlidingCounter(window)

    def handle(self, event: PacketEvent) -> Alert | None:
        if "S" not in event.flags or "A" in event.flags:
            return None
        count = self._syns.add((event.dst_ip, event.dst_port), event.timestamp)
        if count < self.threshold:
            return None
        return Alert(
            event.timestamp, "SYN Flood", "HIGH", "", event.dst_ip,
            f"{event.dst_ip}:{event.dst_port} received {count} SYNs within {self.window}s "
            f"(latest from {event.src_ip})",
        )


class IcmpFloodDetector:
    """One source sending a burst of pings to the same host."""

    def __init__(self, threshold=config.ICMP_FLOOD_COUNT, window=config.TIME_WINDOW):
        self.threshold = threshold
        self.window = window
        self._pings = SlidingCounter(window)

    def handle(self, event: PacketEvent) -> Alert | None:
        if not event.is_ping:
            return None
        count = self._pings.add((event.src_ip, event.dst_ip), event.timestamp)
        if count < self.threshold:
            return None
        return Alert(
            event.timestamp, "ICMP Flood", "HIGH", event.src_ip, event.dst_ip,
            f"{event.src_ip} sent {count} pings to {event.dst_ip} within {self.window}s",
        )


class BlocklistDetector:
    """Any traffic to or from a known-bad IP address."""

    def __init__(self, blocked: set[str]):
        self.blocked = blocked

    def handle(self, event: PacketEvent) -> Alert | None:
        for ip in (event.src_ip, event.dst_ip):
            if ip in self.blocked:
                return Alert(
                    event.timestamp, "Blocklisted IP", "HIGH", event.src_ip, event.dst_ip,
                    f"traffic between {event.src_ip} and {event.dst_ip}: {ip} is on the blocklist",
                )
        return None


class HighTrafficDetector:
    """Unusual packet volume, either from one host or across the whole network."""

    def __init__(
        self,
        host_threshold=config.HOST_PACKET_COUNT,
        global_rate=config.GLOBAL_PKT_RATE_PER_SEC,
        window=config.TIME_WINDOW,
    ):
        self.host_threshold = host_threshold
        self.global_threshold = global_rate * window
        self.window = window
        self._per_host = SlidingCounter(window)
        self._total = SlidingCounter(window)

    def handle(self, event: PacketEvent) -> Alert | None:
        host_count = self._per_host.add(event.src_ip, event.timestamp)
        total = self._total.add("all", event.timestamp)
        if total >= self.global_threshold:
            return Alert(
                event.timestamp, "High Network Traffic", "LOW", "", "",
                f"network is averaging {total / self.window:.0f} packets/s",
            )
        if host_count >= self.host_threshold:
            return Alert(
                event.timestamp, "High Host Traffic", "LOW", event.src_ip, "",
                f"{event.src_ip} sent {host_count} packets within {self.window}s",
            )
        return None


class BruteForceDetector:
    """One source failing many SSH logins (works on auth.log, not packets)."""

    def __init__(self, threshold=config.BRUTE_FORCE_ATTEMPTS, window=config.BRUTE_FORCE_WINDOW):
        self.threshold = threshold
        self.window = window
        self._failures = SlidingCounter(window)

    def handle(self, event: LoginFailure) -> Alert | None:
        total = 0
        for _ in range(event.count):
            total = self._failures.add(event.src_ip, event.timestamp)
        if total < self.threshold:
            return None
        return Alert(
            event.timestamp, "SSH Brute Force", "HIGH", event.src_ip, "",
            f"{event.src_ip} failed {total} SSH logins within {self.window}s "
            f"(latest user: {event.username})",
        )


def load_blocklist(path: str | Path) -> set[str]:
    """Read one IP per line. Text after '#' is a comment. A missing file is empty."""
    path = Path(path)
    if not path.exists():
        return set()
    blocked = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            blocked.add(str(ipaddress.ip_address(entry)))
        except ValueError:
            raise ValueError(f"{path}, line {number}: '{entry}' is not an IP address") from None
    return blocked


def network_detectors(blocklist: set[str]) -> list:
    """The detectors that run on every packet."""
    return [
        PortScanDetector(),
        SynFloodDetector(),
        IcmpFloodDetector(),
        BlocklistDetector(blocklist),
        HighTrafficDetector(),
    ]
