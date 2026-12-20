"""Parser for the sample authentication log format.

One event per line, space-separated ``key=value`` fields after an
ISO-8601 timestamp::

    2026-12-18T09:15:02Z user=alice.morgan ip=198.51.100.24 result=success service=ssh

Required fields: ``user``, ``ip``, ``result`` (``success``/``failure``).
``service`` defaults to ``unknown``. Extra fields are ignored so the
format can grow without breaking the parser. Blank lines and lines
starting with ``#`` are skipped (not counted as malformed); any other
line that cannot be parsed is counted as malformed and skipped, so one
bad line never aborts a whole run.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    user: str
    ip: str
    success: bool
    service: str = "unknown"
    line_number: int = 0

    @property
    def result(self) -> str:
        return "success" if self.success else "failure"


@dataclass
class ParseResult:
    events: list[AuthEvent] = field(default_factory=list)
    malformed_lines: int = 0
    total_lines: int = 0


def _parse_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp; naive values are assumed to be UTC."""
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_line(line: str, line_number: int = 0) -> AuthEvent | None:
    """Parse one log line, returning ``None`` if it is not a valid event."""
    parts = line.strip().split()
    if len(parts) < 2:
        return None

    try:
        timestamp = _parse_timestamp(parts[0])
    except ValueError:
        return None

    fields: dict[str, str] = {}
    for token in parts[1:]:
        if "=" not in token:
            return None
        key, _, value = token.partition("=")
        if not key or not value:
            return None
        fields[key.lower()] = value

    user = fields.get("user", "")
    ip = fields.get("ip", "")
    result = fields.get("result", "").lower()
    if not user or not ip or result not in {"success", "failure"}:
        return None

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    return AuthEvent(
        timestamp=timestamp,
        user=user,
        ip=ip,
        success=(result == "success"),
        service=fields.get("service", "unknown").lower(),
        line_number=line_number,
    )


def parse_lines(lines: Iterable[str]) -> ParseResult:
    """Parse an iterable of lines, counting (not raising on) bad lines."""
    result = ParseResult()
    for number, raw in enumerate(lines, start=1):
        result.total_lines += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        event = parse_line(stripped, line_number=number)
        if event is None:
            result.malformed_lines += 1
        else:
            result.events.append(event)
    result.events.sort(key=lambda event: event.timestamp)
    return result
