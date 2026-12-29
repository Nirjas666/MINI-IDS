#!/usr/bin/env python3
"""Generate demo.pcap: normal traffic with four attacks mixed in.

Nothing is sent over the network. The packets are only written to a file.
"""

import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

START = 1767268800  # 2026-01-01 12:00:00 UTC
CLIENT, SERVER, DNS_SERVER = "192.168.1.20", "192.168.1.10", "192.168.1.1"
ATTACKER, BAD_IP = "192.168.1.66", "203.0.113.66"

random.seed(1)  # same capture every time
packets = []


def add(offset, packet):
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / packet
    packet.time = START + offset
    packets.append(packet)


# Normal traffic for a minute: DNS lookups and short web requests
for second in range(60):
    port = random.randint(32768, 60999)
    query = DNS(rd=1, qd=DNSQR(qname="example.com"))
    add(second, IP(src=CLIENT, dst=DNS_SERVER) / UDP(sport=port, dport=53) / query)
    add(second + 0.02, IP(src=DNS_SERVER, dst=CLIENT) / UDP(sport=53, dport=port) / query)
    there = IP(src=CLIENT, dst=SERVER)
    back = IP(src=SERVER, dst=CLIENT)
    add(second + 0.10, there / TCP(sport=port, dport=443, flags="S"))
    add(second + 0.11, back / TCP(sport=443, dport=port, flags="SA"))
    add(second + 0.12, there / TCP(sport=port, dport=443, flags="A"))
    for i in range(random.randint(2, 8)):
        add(second + 0.2 + i / 50, back / TCP(sport=443, dport=port, flags="PA") / ("x" * 100))

# 10s: SYN scan of ports 1-100
for i in range(100):
    probe = IP(src=ATTACKER, dst=SERVER)
    reply = IP(src=SERVER, dst=ATTACKER)
    add(10 + i * 0.03, probe / TCP(sport=40000, dport=i + 1, flags="S"))
    add(10.001 + i * 0.03, reply / TCP(sport=i + 1, dport=40000, flags="RA"))

# 25s: SYN flood on port 80 from spoofed addresses
for i in range(300):
    spoofed = f"198.51.100.{random.randint(1, 254)}"
    add(25 + i * 0.01, IP(src=spoofed, dst=SERVER) / TCP(sport=1024 + i, dport=80, flags="S"))

# 40s: ping flood
for i in range(200):
    add(40 + i * 0.01, IP(src=ATTACKER, dst=SERVER) / ICMP(type=8, seq=i))

# 52s: a client contacts a blocklisted address
add(52, IP(src=CLIENT, dst=BAD_IP) / TCP(sport=50000, dport=4444, flags="S"))

packets.sort(key=lambda p: p.time)
output = Path(__file__).with_name("demo.pcap")
wrpcap(str(output), packets)
print(f"Wrote {len(packets)} packets to {output}")
