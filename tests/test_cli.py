"""End-to-end tests: run the program on the files in examples/."""

import csv
import json
from pathlib import Path

import pytest

from mini_ids.cli import main
from mini_ids.events import Alert
from mini_ids.logger import format_alert

ROOT = Path(__file__).parent.parent


def read_alerts(log_dir):
    return [json.loads(line) for line in (log_dir / "alerts.jsonl").read_text().splitlines()]


def test_demo_capture_finds_each_attack_exactly_once(tmp_path, capsys):
    code = main([
        "--pcap", str(ROOT / "examples/demo.pcap"),
        "--blocklist", str(ROOT / "feeds/blocklist.txt"),
        "--log-dir", str(tmp_path),
    ])
    assert code == 0
    alerts = read_alerts(tmp_path)
    assert [a["attack"] for a in alerts] == [
        "Port Scan", "SYN Flood", "ICMP Flood", "Blocklisted IP",
    ]
    assert alerts[0]["src_ip"] == "192.168.1.66"
    assert alerts[0]["mitre"]["id"] == "T1046"
    assert alerts[0]["timestamp"].startswith("2026-01-01T12:00:10")
    with open(tmp_path / "packets.csv", newline="") as f:
        rows = list(csv.DictReader(f))
    assert f"{len(rows)} packets analysed, 4 alerts" in capsys.readouterr().out


def test_auth_log_finds_only_the_attacker(tmp_path):
    assert main(["--auth-log", str(ROOT / "examples/auth.log"), "--log-dir", str(tmp_path)]) == 0
    assert [(a["attack"], a["src_ip"]) for a in read_alerts(tmp_path)] == [
        ("SSH Brute Force", "203.0.113.66"),
    ]


@pytest.mark.parametrize("option", ["--pcap", "--auth-log"])
def test_missing_file_is_a_clean_error(option, tmp_path, capsys):
    assert main([option, str(tmp_path / "nope"), "--log-dir", str(tmp_path)]) == 1
    assert "nope" in capsys.readouterr().err


def test_control_characters_are_escaped():
    alert = Alert(0, "SSH Brute Force", "HIGH", "", "", "user \x1b[2Jroot")
    assert "\x1b" not in format_alert(alert)
