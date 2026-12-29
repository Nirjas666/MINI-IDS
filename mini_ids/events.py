"""Data types passed between the capture, detection and logging stages."""

from __future__ import annotations

from dataclasses import dataclass

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6

ICMP_ECHO_REQUEST = 8


@dataclass(frozen=True)
class PacketEvent:
    """The packet fields that the detectors need."""

    timestamp: float  # seconds since the epoch, taken from the packet itself
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None = None
    dst_port: int | None = None
    size: int = 0
    flags: str = ""  # TCP flags as letters, e.g. "S" or "SA"
    is_ping: bool = False


@dataclass(frozen=True)
class LoginFailure:
    """One or more failed SSH logins reported by a single auth.log line."""

    timestamp: float
    src_ip: str
    username: str
    count: int = 1


@dataclass(frozen=True)
class Alert:
    """A detection result."""

    timestamp: float
    attack: str
    severity: str
    src_ip: str
    dst_ip: str
    description: str


def parse_packet(pkt) -> PacketEvent | None:
    """Convert a Scapy packet to a PacketEvent, or None if it is not IP traffic."""
    if IP in pkt:
        ip = pkt[IP]
    elif IPv6 in pkt:
        ip = pkt[IPv6]
    else:
        return None

    protocol, src_port, dst_port, flags, is_ping = "OTHER", None, None, "", False
    if TCP in pkt:
        protocol = "TCP"
        src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
        flags = str(pkt[TCP].flags)
    elif UDP in pkt:
        protocol = "UDP"
        src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
    elif ICMP in pkt:
        protocol = "ICMP"
        is_ping = pkt[ICMP].type == ICMP_ECHO_REQUEST
    elif ICMPv6EchoRequest in pkt:
        protocol = "ICMP"
        is_ping = True

    return PacketEvent(
        timestamp=float(pkt.time),
        src_ip=ip.src,
        dst_ip=ip.dst,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        size=len(pkt),
        flags=flags,
        is_ping=is_ping,
    )
