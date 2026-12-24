"""Command-line interface for the security auth-log monitor.

Examples::

    python -m security_log_monitor samples/sample_auth.log
    python -m security_log_monitor samples/sample_auth.log --json
    cat samples/sample_auth.log | python -m security_log_monitor -

Exit codes: 0 = no alert at/above the ``--fail-on`` severity
(default ``high``), 1 = such an alert was found, 2 = usage/IO error.
That makes the tool usable as a simple check in scripts or CI.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections import Counter
from typing import Sequence, TextIO

from .detector import SEVERITY_ORDER, Alert, DetectorConfig, detect_all
from .parser import ParseResult, parse_lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-log-monitor",
        description=(
            "Detect brute force, password spraying, success-after-many-"
            "failures, and off-hours logins in a key=value auth log."
        ),
    )
    parser.add_argument(
        "logfile",
        nargs="?",
        default="-",
        help="path to the auth log, or '-' / omitted to read stdin",
    )
    parser.add_argument(
        "--json", action="store_true", help="emit the report as JSON"
    )
    parser.add_argument(
        "--fail-on",
        choices=["high", "medium", "low", "never"],
        default="high",
        help="exit 1 when an alert at or above this severity is found "
        "(default: high)",
    )
    parser.add_argument("--brute-threshold", type=int, default=8,
                        help="failures per user/IP that trigger brute force "
                        "(default: 8)")
    parser.add_argument("--brute-window-minutes", type=int, default=10,
                        help="brute-force window in minutes (default: 10)")
    parser.add_argument("--spray-threshold-users", type=int, default=8,
                        help="distinct users per IP that trigger password "
                        "spraying (default: 8)")
    parser.add_argument("--spray-window-minutes", type=int, default=15,
                        help="password-spraying window in minutes "
                        "(default: 15)")
    parser.add_argument("--success-failure-threshold", type=int, default=5,
                        help="failures before a success that trigger an "
                        "alert (default: 5)")
    parser.add_argument("--business-start-hour", type=int, default=6,
                        help="business hours start, UTC hour (default: 6)")
    parser.add_argument("--business-end-hour", type=int, default=22,
                        help="business hours end, UTC hour (default: 22)")
    parser.add_argument("--allow-ip", action="append", default=[],
                        metavar="IP",
                        help="suppress alerts from this source IP, for "
                        "example a known admin jump host; repeatable")
    parser.add_argument("--allow-user", action="append", default=[],
                        metavar="USER",
                        help="suppress alerts for this user, for example "
                        "an on-call admin who works nights; repeatable. "
                        "Multi-user spray alerts are not suppressed by "
                        "user, only by --allow-ip")
    return parser


def apply_allowlist(alerts: list[Alert], allow_ips: set[str],
                    allow_users: set[str]) -> tuple[list[Alert], int]:
    """Split alerts into (kept, suppressed_count) using the allowlist."""
    kept = [
        alert for alert in alerts
        if alert.ip not in allow_ips
        and not (alert.user and alert.user in allow_users)
    ]
    return kept, len(alerts) - len(kept)


def summarize(result: ParseResult, alerts: list[Alert],
              suppressed_alerts: int = 0) -> dict:
    events = result.events
    by_severity = Counter(alert.severity for alert in alerts)
    summary = {
        "total_lines": result.total_lines,
        "parsed_events": len(events),
        "malformed_lines": result.malformed_lines,
        "successes": sum(1 for event in events if event.success),
        "failures": sum(1 for event in events if not event.success),
        "unique_users": len({event.user for event in events}),
        "unique_source_ips": len({event.ip for event in events}),
        "first_event": None,
        "last_event": None,
        "alerts_total": len(alerts),
        "suppressed_alerts": suppressed_alerts,
        "alerts_by_severity": {
            severity: by_severity.get(severity, 0)
            for severity in ("high", "medium", "low")
        },
    }
    if events:
        summary["first_event"] = (
            events[0].timestamp.isoformat().replace("+00:00", "Z")
        )
        summary["last_event"] = (
            events[-1].timestamp.isoformat().replace("+00:00", "Z")
        )
    return summary


def render_text(summary: dict, alerts: list[Alert]) -> str:
    lines = [
        "Security Auth-Log Monitor",
        "=" * 25,
        "",
        "Summary",
        "-" * 7,
        f"Events parsed:      {summary['parsed_events']} "
        f"({summary['successes']} success, {summary['failures']} failure)",
        f"Malformed lines:    {summary['malformed_lines']}",
        f"Unique users:       {summary['unique_users']}",
        f"Unique source IPs:  {summary['unique_source_ips']}",
    ]
    if summary["first_event"]:
        lines.append(
            f"Time range (UTC):   {summary['first_event']} to "
            f"{summary['last_event']}"
        )
    counts = summary["alerts_by_severity"]
    lines += [
        f"Alerts:             {summary['alerts_total']} "
        f"({counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low)",
    ]
    if summary.get("suppressed_alerts"):
        lines.append(
            f"Suppressed:          {summary['suppressed_alerts']} "
            "alert(s) matched the allowlist"
        )
    lines += [
        "",
        "Alerts",
        "-" * 6,
    ]
    if not alerts:
        lines.append("No alerts. Nothing matched the detection rules.")
    for index, alert in enumerate(alerts, start=1):
        lines += [
            f"{index}. [{alert.severity.upper()}] {alert.rule}",
            f"   {alert.title}",
            f"   User: {alert.user or '(multiple)'}  Source IP: {alert.ip}",
            f"   Evidence: {alert.evidence_count} event(s), "
            f"first {alert.first_seen:%Y-%m-%d %H:%M:%S} UTC, "
            f"last {alert.last_seen:%Y-%m-%d %H:%M:%S} UTC",
        ]
        targeted = alert.details.get("users_targeted")
        if targeted:
            lines.append(f"   Users targeted: {', '.join(targeted)}")
    return "\n".join(lines)


def main(
    argv: Sequence[str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    args = build_parser().parse_args(argv)
    out = stdout if stdout is not None else sys.stdout

    config = DetectorConfig(
        brute_force_threshold=args.brute_threshold,
        brute_force_window_minutes=args.brute_window_minutes,
        spray_threshold_users=args.spray_threshold_users,
        spray_window_minutes=args.spray_window_minutes,
        success_failure_threshold=args.success_failure_threshold,
        business_start_hour=args.business_start_hour,
        business_end_hour=args.business_end_hour,
    )
    try:
        config.validate()
        allow_ips = {str(ipaddress.ip_address(ip)) for ip in args.allow_ip}
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    allow_users = set(args.allow_user)

    try:
        if args.logfile == "-":
            source = stdin if stdin is not None else sys.stdin
            result = parse_lines(source)
        else:
            with open(args.logfile, encoding="utf-8") as handle:
                result = parse_lines(handle)
    except OSError as exc:
        print(f"error: cannot read log file: {exc}", file=sys.stderr)
        return 2

    alerts, suppressed = apply_allowlist(
        detect_all(result.events, config), allow_ips, allow_users
    )
    summary = summarize(result, alerts, suppressed_alerts=suppressed)

    if args.json:
        payload = {
            "summary": summary,
            "alerts": [alert.to_dict() for alert in alerts],
        }
        print(json.dumps(payload, indent=2), file=out)
    else:
        print(render_text(summary, alerts), file=out)

    if args.fail_on != "never":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(
            SEVERITY_ORDER[alert.severity] >= threshold for alert in alerts
        ):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
