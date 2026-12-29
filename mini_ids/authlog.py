"""Finds failed SSH logins in a Linux auth.log file."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

from .events import LoginFailure

# Header: "Jun 10 12:34:56 host process[pid]: message" (classic syslog) or
# "2026-06-10T12:34:56.123456+00:00 host process[pid]: message" (newer distros)
LINE_RE = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<time>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
# syslog folds identical lines: "message repeated 3 times: [ Failed password ...]"
REPEATED_RE = re.compile(r"^message repeated (?P<count>\d+) times: \[ ?(?P<message>.*)\]$")
# The username is chosen by the attacker, so it may itself contain "from 1.2.3.4".
# The greedy match plus the fixed line ending always picks the real address.
FAILED_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+(?: ssh2)?$"
)


def parse_timestamp(text: str, now: datetime | None = None) -> float:
    """Parse either timestamp style. Classic syslog has no year, so infer it."""
    if text[0].isdigit():
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    now = now or datetime.now()
    text = " ".join(text.split())
    # Newest year that does not put the entry in the future (up to 8 for Feb 29).
    for year in range(now.year, now.year - 9, -1):
        try:
            parsed = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if parsed <= now + timedelta(days=1):
            return parsed.timestamp()
    raise ValueError(f"unrecognised timestamp: {text}")


def parse_line(line: str) -> LoginFailure | None:
    """Return the failed login described by a log line, or None."""
    header = LINE_RE.match(line.strip())
    if not header or not header["process"].startswith("sshd"):
        return None

    message, count = header["message"], 1
    repeated = REPEATED_RE.match(message)
    if repeated:
        message, count = repeated["message"], int(repeated["count"])

    failed = FAILED_RE.match(message)
    if not failed:
        return None
    try:
        timestamp = parse_timestamp(header["time"])
    except ValueError:
        return None
    return LoginFailure(timestamp, failed["ip"], failed["user"], count)


def read_failures(path: str | Path) -> Iterator[LoginFailure]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            failure = parse_line(line)
            if failure:
                yield failure
