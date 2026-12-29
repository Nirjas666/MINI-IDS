from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether

from mini_ids.events import parse_packet


def test_tcp_packet():
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=22, flags="SA")
    pkt.time = 1000.5
    event = parse_packet(pkt)
    assert (event.timestamp, event.src_ip, event.dst_ip) == (1000.5, "10.0.0.1", "10.0.0.2")
    assert (event.protocol, event.src_port, event.dst_port) == ("TCP", 1234, 22)
    assert event.flags == "SA"


def test_udp_and_ipv6():
    event = parse_packet(IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=5000, dport=53))
    assert (event.protocol, event.src_ip, event.dst_port) == ("UDP", "2001:db8::1", 53)


def test_only_echo_requests_are_pings():
    assert parse_packet(IP() / ICMP(type=8)).is_ping
    assert not parse_packet(IP() / ICMP(type=0)).is_ping
    assert parse_packet(IPv6() / ICMPv6EchoRequest()).is_ping


def test_non_ip_packets_are_skipped():
    assert parse_packet(Ether() / ARP()) is None
