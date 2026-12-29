import pytest

from mini_ids.detectors import (
    BlocklistDetector,
    BruteForceDetector,
    HighTrafficDetector,
    IcmpFloodDetector,
    PortScanDetector,
    SynFloodDetector,
    load_blocklist,
)
from mini_ids.events import LoginFailure, PacketEvent

A, B = "10.0.0.1", "10.0.0.2"


def tcp(t, src=A, dst=B, sport=50000, dport=80, flags="S"):
    return PacketEvent(t, src, dst, "TCP", sport, dport, 60, flags)


def alerts(detector, events):
    return [a for a in map(detector.handle, events) if a]


def test_port_scan_alerts_at_threshold():
    events = [tcp(i * 0.1, dport=i) for i in range(1, 6)]
    assert alerts(PortScanDetector(threshold=6), events) == []
    found = alerts(PortScanDetector(threshold=5), events)
    assert [(a.attack, a.src_ip, a.dst_ip) for a in found] == [("Port Scan", A, B)]


@pytest.mark.parametrize("flags", ["S", "F", "", "FPU"])
def test_port_scan_covers_stealth_scans(flags):
    events = [tcp(0, dport=i, flags=flags) for i in range(5)]
    assert alerts(PortScanDetector(threshold=5), events)


def test_slow_connections_are_not_a_port_scan():
    # Regression: ports used to be remembered forever, so any host got flagged eventually.
    events = [tcp(i * 5, dport=i) for i in range(100)]
    assert alerts(PortScanDetector(threshold=5, window=10), events) == []


def test_server_replies_are_not_a_port_scan():
    tcp_replies = [tcp(0, sport=443, dport=40000 + i, flags="SA") for i in range(50)]
    refusals = [tcp(0, sport=i, dport=40000 + i, flags="RA") for i in range(50)]
    dns = [PacketEvent(0, A, B, "UDP", 53, 40000 + i) for i in range(50)]
    assert alerts(PortScanDetector(threshold=5), tcp_replies + refusals + dns) == []


def test_syn_flood_from_spoofed_sources():
    events = [tcp(i * 0.01, src=f"198.51.100.{i}") for i in range(10)]
    found = alerts(SynFloodDetector(threshold=10), events)
    assert [(a.attack, a.dst_ip) for a in found] == [("SYN Flood", B)]


def test_syn_ack_is_not_a_syn_flood():
    assert alerts(SynFloodDetector(threshold=5), [tcp(0, flags="SA")] * 20) == []


def test_icmp_flood_counts_only_pings():
    ping = PacketEvent(0, A, B, "ICMP", is_ping=True)
    reply = PacketEvent(0, B, A, "ICMP")
    assert alerts(IcmpFloodDetector(threshold=5), [reply] * 20) == []
    assert alerts(IcmpFloodDetector(threshold=5), [ping] * 5)[0].src_ip == A


def test_blocklist_matches_both_directions():
    detector = BlocklistDetector({B})
    assert len(alerts(detector, [tcp(0), tcp(0, src=B, dst=A), tcp(0, dst="10.0.0.3")])) == 2


def test_high_traffic_per_host_and_global():
    host = alerts(HighTrafficDetector(host_threshold=5, global_rate=100), [tcp(0)] * 5)
    assert [a.attack for a in host] == ["High Host Traffic"]
    spread = [tcp(0, src=f"10.0.1.{i}") for i in range(20)]
    total = alerts(HighTrafficDetector(host_threshold=5, global_rate=2, window=10), spread)
    assert [a.attack for a in total] == ["High Network Traffic"]


def test_brute_force_respects_window_and_repeat_count():
    slow = [LoginFailure(i * 60, A, "root") for i in range(10)]
    assert alerts(BruteForceDetector(threshold=5, window=60), slow) == []
    folded = [LoginFailure(0, A, "root"), LoginFailure(1, A, "root", count=4)]
    assert len(alerts(BruteForceDetector(threshold=5, window=60), folded)) == 1


def test_load_blocklist(tmp_path):
    path = tmp_path / "blocklist.txt"
    path.write_text("# comment\n\n203.0.113.66  # bad\n2001:DB8::1\n")
    assert load_blocklist(path) == {"203.0.113.66", "2001:db8::1"}
    assert load_blocklist(tmp_path / "missing.txt") == set()
    path.write_text("not-an-ip\n")
    with pytest.raises(ValueError, match="line 1"):
        load_blocklist(path)
