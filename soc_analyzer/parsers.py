"""Parsers pour auth.log (sshd) et access logs web au format combined."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from urllib.parse import unquote_plus

from .models import AuthEvent, WebEvent

# Exemple : "Nov 26 10:15:01 srv01 sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 4242 ssh2"
_SYSLOG_PREFIX = r"^(?P<ts>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s(?P<host>\S+)\ssshd\[\d+\]:\s"
_FAILED = re.compile(
    _SYSLOG_PREFIX
    + r"Failed (?:password|publickey) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)
_ACCEPTED = re.compile(
    _SYSLOG_PREFIX + r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)

# Exemple : 203.0.113.9 - - [26/Nov/2026:10:15:01 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "curl/8.0"
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)


def _parse_syslog_ts(raw: str, year: int) -> datetime:
    # syslog n'inclut pas l'année : on l'injecte explicitement.
    return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")


def parse_auth_log(lines: Iterable[str], year: int | None = None) -> Iterator[AuthEvent]:
    """Transforme les lignes sshd de auth.log en AuthEvent. Ignore les lignes non pertinentes."""
    year = year or datetime.now().year
    for line in lines:
        if m := _FAILED.search(line):
            yield AuthEvent(
                timestamp=_parse_syslog_ts(m["ts"], year),
                host=m["host"],
                user=m["user"],
                src_ip=m["ip"],
                success=False,
                invalid_user=bool(m["invalid"]),
            )
        elif m := _ACCEPTED.search(line):
            yield AuthEvent(
                timestamp=_parse_syslog_ts(m["ts"], year),
                host=m["host"],
                user=m["user"],
                src_ip=m["ip"],
                success=True,
            )


def parse_access_log(lines: Iterable[str]) -> Iterator[WebEvent]:
    """Transforme un access log (format combined) en WebEvent. Le chemin est URL-décodé."""
    for line in lines:
        m = _COMBINED.match(line)
        if not m:
            continue
        yield WebEvent(
            # Normalisé en UTC "naïf" pour être comparable aux timestamps syslog.
            timestamp=datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None),
            src_ip=m["ip"],
            method=m["method"],
            path=unquote_plus(m["path"]),
            status=int(m["status"]),
            user_agent=m["ua"],
        )
