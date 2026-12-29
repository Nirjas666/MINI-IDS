from datetime import datetime

import pytest

from mini_ids.authlog import parse_line, parse_timestamp

FAILED = "Failed password for root from 203.0.113.5 port 4022 ssh2"


@pytest.mark.parametrize("prefix", [
    "Jun  1 12:34:56 host sshd[987]: ",
    "<34>Jun 10 12:34:56 host sshd: ",
    "2026-06-10T12:34:56.123456+02:00 host sshd-session[987]: ",
])
def test_supported_line_formats(prefix):
    failure = parse_line(prefix + FAILED)
    assert (failure.src_ip, failure.username, failure.count) == ("203.0.113.5", "root", 1)


def test_invalid_user_and_folded_lines():
    line = "Jun 10 12:34:56 host sshd[1]: Failed password for invalid user bob from ::1 port 1 ssh2"
    assert parse_line(line).username == "bob"
    folded = f"Jun 10 12:34:56 host sshd[1]: message repeated 3 times: [ {FAILED}]"
    assert parse_line(folded).count == 3


def test_username_cannot_fake_the_source_address():
    line = (
        "Jun 10 12:34:56 host sshd[1]: Failed password for invalid user "
        "x from 8.8.8.8 port 22 ssh2 from 203.0.113.5 port 4022 ssh2"
    )
    assert parse_line(line).src_ip == "203.0.113.5"


@pytest.mark.parametrize("line", [
    "",
    "not a log line",
    "Jun 10 12:34:56 host sshd[1]: Accepted password for root from 10.0.0.1 port 1 ssh2",
    f"Jun 10 12:34:56 host other[1]: {FAILED}",
    f"Xyz 99 12:34:56 host sshd[1]: {FAILED}",
])
def test_other_lines_are_ignored(line):
    assert parse_line(line) is None


@pytest.mark.parametrize("now, text, year", [
    (datetime(2026, 6, 30), "Jun 10 12:00:00", 2026),
    (datetime(2026, 1, 2), "Dec 31 23:59:59", 2025),
    (datetime(2026, 6, 30), "Feb 29 12:00:00", 2024),
])
def test_missing_year_is_inferred(now, text, year):
    assert datetime.fromtimestamp(parse_timestamp(text, now)).year == year
