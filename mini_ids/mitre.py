"""Maps attacks to MITRE ATT&CK techniques (https://attack.mitre.org)."""

from __future__ import annotations

from typing import NamedTuple


class Technique(NamedTuple):
    id: str
    name: str
    tactic: str


# Blocklist and traffic-volume alerts are left out on purpose: on their own they
# do not show which technique is being used.
TECHNIQUES = {
    "Port Scan": Technique("T1046", "Network Service Discovery", "Discovery"),
    "SYN Flood": Technique("T1499.001", "OS Exhaustion Flood", "Impact"),
    "ICMP Flood": Technique("T1498.001", "Direct Network Flood", "Impact"),
    "SSH Brute Force": Technique("T1110", "Brute Force", "Credential Access"),
}


def lookup(attack: str) -> Technique | None:
    return TECHNIQUES.get(attack)
