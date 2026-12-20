"""Rule-based detection over parsed authentication events.

Each detector is a pure function of the event list plus a
:class:`DetectorConfig`, which keeps the rules easy to unit-test and
to explain. Thresholds are deliberately configurable: in a real
environment they would be tuned against a baseline of normal traffic,
which this simulated dataset does not have.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .parser import AuthEvent

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class DetectorConfig:
    """Thresholds for every detector (all windows in minutes)."""

    brute_force_threshold: int = 8
    brute_force_window_minutes: int = 10
    spray_threshold_users: int = 8
    spray_window_minutes: int = 15
    # Spraying tries few passwords per account; a source hammering one
    # account many times is brute force, not spraying.
    spray_max_failures_per_user: int = 3
    success_failure_threshold: int = 5
    success_failure_window_minutes: int = 30
    # Successful logins outside [business_start_hour, business_end_hour)
    # UTC are flagged. Real deployments would use local time per user.
    business_start_hour: int = 6
    business_end_hour: int = 22

    def validate(self) -> None:
        for name in (
            "brute_force_threshold",
            "brute_force_window_minutes",
            "spray_threshold_users",
            "spray_window_minutes",
            "spray_max_failures_per_user",
            "success_failure_threshold",
            "success_failure_window_minutes",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        if not (0 <= self.business_start_hour < self.business_end_hour <= 24):
            raise ValueError(
                "business hours must satisfy "
                "0 <= business_start_hour < business_end_hour <= 24"
            )


@dataclass
class Alert:
    rule: str
    severity: str
    title: str
    ip: str
    first_seen: datetime
    last_seen: datetime
    evidence_count: int
    user: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "user": self.user,
            "ip": self.ip,
            "evidence_count": self.evidence_count,
            "first_seen": self.first_seen.isoformat().replace("+00:00", "Z"),
            "last_seen": self.last_seen.isoformat().replace("+00:00", "Z"),
            "details": self.details,
        }


def _best_window(
    events: list[AuthEvent], window: timedelta
) -> list[AuthEvent]:
    """Return the densest run of events fitting inside ``window``.

    Two-pointer sliding window over time-sorted events; ties keep the
    earliest window so results are deterministic.
    """
    best: list[AuthEvent] = []
    start = 0
    for end, event in enumerate(events):
        while event.timestamp - events[start].timestamp > window:
            start += 1
        current = events[start : end + 1]
        if len(current) > len(best):
            best = current
    return best


def detect_brute_force(
    events: list[AuthEvent], config: DetectorConfig
) -> list[Alert]:
    """Many failures against one (user, source IP) in a short window."""
    groups: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if not event.success:
            groups[(event.user, event.ip)].append(event)

    alerts = []
    window = timedelta(minutes=config.brute_force_window_minutes)
    for (user, ip), failures in sorted(groups.items()):
        densest = _best_window(failures, window)
        if len(densest) < config.brute_force_threshold:
            continue
        severity = (
            "high"
            if len(densest) >= config.brute_force_threshold * 2
            else "medium"
        )
        alerts.append(
            Alert(
                rule="brute_force",
                severity=severity,
                title=(
                    f"{len(densest)} failed logins for '{user}' from {ip} "
                    f"within {config.brute_force_window_minutes} minutes"
                ),
                user=user,
                ip=ip,
                first_seen=densest[0].timestamp,
                last_seen=densest[-1].timestamp,
                evidence_count=len(densest),
                details={
                    "failures_in_window": len(densest),
                    "total_failures_for_user_ip": len(failures),
                    "window_minutes": config.brute_force_window_minutes,
                    "threshold": config.brute_force_threshold,
                    "services": sorted({e.service for e in densest}),
                },
            )
        )
    return alerts


def detect_password_spraying(
    events: list[AuthEvent], config: DetectorConfig
) -> list[Alert]:
    """One source IP failing against many distinct users, few tries each.

    Spraying stays under per-account lockout thresholds by trying one
    or two common passwords across many accounts, so the signal is
    breadth (distinct users) rather than depth (failures per user).
    """
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if not event.success:
            by_ip[event.ip].append(event)

    alerts = []
    window = timedelta(minutes=config.spray_window_minutes)
    for ip, failures in sorted(by_ip.items()):
        # Slide a window and score it by distinct users whose failure
        # count inside the window stays at spray-like levels.
        best: list[AuthEvent] = []
        best_users: set[str] = set()
        start = 0
        for end, event in enumerate(failures):
            while event.timestamp - failures[start].timestamp > window:
                start += 1
            current = failures[start : end + 1]
            per_user: dict[str, int] = defaultdict(int)
            for item in current:
                per_user[item.user] += 1
            spray_users = {
                user
                for user, count in per_user.items()
                if count <= config.spray_max_failures_per_user
            }
            if len(spray_users) > len(best_users):
                best_users = spray_users
                best = [e for e in current if e.user in spray_users]
        if len(best_users) < config.spray_threshold_users:
            continue
        severity = (
            "high"
            if len(best_users) >= config.spray_threshold_users + 4
            else "medium"
        )
        alerts.append(
            Alert(
                rule="password_spraying",
                severity=severity,
                title=(
                    f"{ip} failed logins against {len(best_users)} distinct "
                    f"users within {config.spray_window_minutes} minutes"
                ),
                user=None,
                ip=ip,
                first_seen=best[0].timestamp,
                last_seen=best[-1].timestamp,
                evidence_count=len(best),
                details={
                    "distinct_users": len(best_users),
                    "users_targeted": sorted(best_users),
                    "failures_in_window": len(best),
                    "window_minutes": config.spray_window_minutes,
                    "threshold_users": config.spray_threshold_users,
                    "max_failures_per_user": config.spray_max_failures_per_user,
                    "services": sorted({e.service for e in best}),
                },
            )
        )
    return alerts


def detect_success_after_failures(
    events: list[AuthEvent], config: DetectorConfig
) -> list[Alert]:
    """A success shortly after many failures for the same user/IP.

    This is the pattern that suggests guessing eventually worked, so
    it is always high severity.
    """
    failures_by_pair: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if not event.success:
            failures_by_pair[(event.user, event.ip)].append(event)

    alerts = []
    window = timedelta(minutes=config.success_failure_window_minutes)
    for event in events:
        if not event.success:
            continue
        prior = [
            failure
            for failure in failures_by_pair.get((event.user, event.ip), [])
            if event.timestamp - window <= failure.timestamp < event.timestamp
        ]
        if len(prior) < config.success_failure_threshold:
            continue
        alerts.append(
            Alert(
                rule="success_after_many_failures",
                severity="high",
                title=(
                    f"'{event.user}' logged in from {event.ip} after "
                    f"{len(prior)} failures in the previous "
                    f"{config.success_failure_window_minutes} minutes"
                ),
                user=event.user,
                ip=event.ip,
                first_seen=prior[0].timestamp,
                last_seen=event.timestamp,
                evidence_count=len(prior) + 1,
                details={
                    "failures_before_success": len(prior),
                    "window_minutes": config.success_failure_window_minutes,
                    "threshold": config.success_failure_threshold,
                    "service": event.service,
                },
            )
        )
    return alerts


def detect_off_hours_logins(
    events: list[AuthEvent], config: DetectorConfig
) -> list[Alert]:
    """Successful logins outside configured business hours (UTC)."""
    alerts = []
    for event in events:
        if not event.success:
            continue
        hour = event.timestamp.hour
        if config.business_start_hour <= hour < config.business_end_hour:
            continue
        alerts.append(
            Alert(
                rule="off_hours_login",
                severity="medium",
                title=(
                    f"'{event.user}' logged in from {event.ip} at "
                    f"{event.timestamp:%H:%M} UTC, outside business hours "
                    f"({config.business_start_hour:02d}:00-"
                    f"{config.business_end_hour:02d}:00 UTC)"
                ),
                user=event.user,
                ip=event.ip,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                evidence_count=1,
                details={
                    "hour_utc": hour,
                    "business_start_hour": config.business_start_hour,
                    "business_end_hour": config.business_end_hour,
                    "service": event.service,
                },
            )
        )
    return alerts


def detect_all(
    events: list[AuthEvent], config: DetectorConfig | None = None
) -> list[Alert]:
    """Run every detector; alerts sorted by severity, then time."""
    config = config or DetectorConfig()
    config.validate()
    ordered = sorted(events, key=lambda event: event.timestamp)
    alerts = [
        *detect_brute_force(ordered, config),
        *detect_password_spraying(ordered, config),
        *detect_success_after_failures(ordered, config),
        *detect_off_hours_logins(ordered, config),
    ]
    alerts.sort(
        key=lambda alert: (
            -SEVERITY_ORDER[alert.severity],
            alert.first_seen,
            alert.rule,
        )
    )
    return alerts
