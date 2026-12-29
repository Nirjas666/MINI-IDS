"""Writes alerts and packets to the terminal and to files in the log folder."""

from __future__ import annotations

import csv
import json
import sys
from dataclasses import asdict, astuple, fields
from datetime import datetime, timezone
from pathlib import Path

from . import mitre
from .events import Alert, PacketEvent

COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m"}
RESET = "\033[0m"


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, timezone.utc)


def _printable(text: str) -> str:
    """Escape control characters, since usernames in log files are untrusted."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def format_alert(alert: Alert) -> str:
    line = (
        f"{_utc(alert.timestamp):%Y-%m-%d %H:%M:%S} [{alert.severity}] "
        f"{alert.attack}: {_printable(alert.description)}"
    )
    technique = mitre.lookup(alert.attack)
    return f"{line} [MITRE {technique.id} {technique.name}]" if technique else line


class EventLogger:
    """Appends to alerts.log (text), alerts.jsonl (JSON) and packets.csv."""

    def __init__(self, log_dir: str | Path):
        log_dir = Path(log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        # buffering=1 writes each alert to disk immediately
        self._text = open(log_dir / "alerts.log", "a", encoding="utf-8", buffering=1)
        self._json = open(log_dir / "alerts.jsonl", "a", encoding="utf-8", buffering=1)
        self._csv_file = open(log_dir / "packets.csv", "a", encoding="utf-8", newline="")
        self._csv = csv.writer(self._csv_file)
        if self._csv_file.tell() == 0:
            self._csv.writerow(f.name for f in fields(PacketEvent))

    def alert(self, alert: Alert) -> None:
        line = format_alert(alert)
        self._text.write(line + "\n")
        if sys.stdout.isatty():
            line = f"{COLORS[alert.severity]}{line}{RESET}"
        print(line, flush=True)

        technique = mitre.lookup(alert.attack)
        record = asdict(alert)
        record["timestamp"] = _utc(alert.timestamp).isoformat()
        record["mitre"] = technique._asdict() if technique else None
        self._json.write(json.dumps(record) + "\n")

    def packet(self, event: PacketEvent) -> None:
        self._csv.writerow(astuple(event))

    def close(self) -> None:
        for f in (self._text, self._json, self._csv_file):
            f.close()

    def __enter__(self) -> EventLogger:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
