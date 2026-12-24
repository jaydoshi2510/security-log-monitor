# Security Log Monitor

A Python command-line tool that reads an authentication log and flags four
classic credential-attack patterns, **brute force**, **password spraying**,
**success after many failures**, and **off-hours successful logins**, with
severity, evidence counts, and first/last-seen times for every alert.

> **Honest framing:** this is a portfolio/learning project built to
> demonstrate detection logic on simulated data. It is **not** a production
> SIEM, and it does not represent SOC operations experience. The sample log
> is fictional: invented users and RFC 5737 documentation IP addresses
> (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), which are reserved
> for examples and are not routable. No real credentials, hosts, or people
> are represented anywhere in this repository.

## The problem

Failed logins are noise until they form a pattern. One user mistyping a
password twice is normal; eighteen failures against one account in six
minutes, one source IP failing against twelve different accounts, or a
successful login at 02:49 right after seven failures are each a different
kind of signal, and each needs a different detection rule, because
attackers deliberately shape their traffic to stay under simple thresholds
(password spraying exists specifically to avoid per-account lockouts).
This tool implements those four rules transparently, with configurable
thresholds, so the reasoning behind every alert is visible in the output.

## Features

- **Four detectors**, each a pure, unit-tested function:
  brute force, password spraying, success-after-many-failures, off-hours
  successful logins
- **Sliding time windows** (two-pointer scan) instead of fixed clock
  buckets, so a burst split across an hour boundary is still caught
- **Configurable thresholds and windows** via CLI flags, detection tuning
  is explicit, not hard-coded
- **Alert report** with severity (high/medium/low), evidence count,
  first/last seen, source IP, user, and rule-specific details (e.g. the
  full list of users targeted by a spray)
- **Allowlist suppression** with repeatable `--allow-ip` and
  `--allow-user` flags, for known admin hosts and on-call users who
  work nights. Suppressed alerts are counted in the summary, never
  silently dropped, and a user entry cannot hide a multi-user spray
- **Summary statistics**: events parsed, successes/failures, malformed
  lines, unique users/IPs, time range, alerts by severity
- **`--json` output** for piping into other tools
- **Meaningful exit codes** (`0` clean, `1` alert at/above `--fail-on`
  severity, `2` usage/IO error) so it can act as a script/CI check
- **stdin support** (`-` or omit the path)
- **Robust parsing**: malformed lines are counted and skipped, never fatal;
  comments and blank lines are ignored; extra fields are tolerated
- **Python 3.10+ standard library only**, no dependencies to install

## Detection rules

| Rule | Signal | Default threshold | Severity |
|---|---|---|---|
| `brute_force` | Failures for one (user, source IP) pair in a sliding window | ≥ 8 failures in 10 min | Medium; **high** at ≥ 2× threshold |
| `password_spraying` | One source IP failing against many distinct users, few tries each (≤ 3 per user) | ≥ 8 distinct users in 15 min | Medium; **high** at ≥ threshold + 4 users |
| `success_after_many_failures` | A success preceded by many failures for the same (user, IP) | ≥ 5 failures in prior 30 min | **High** (guessing may have worked) |
| `off_hours_login` | Successful login outside business hours (UTC) | Outside 06:00-22:00 UTC | Medium |

Why spraying needs its own rule: a brute-force rule keyed on
(user, IP) never fires during a spray, because each account only sees one
or two failures. The spray detector therefore scores a window by
*distinct users* from one IP and ignores users with many failures in the
window, depth is brute force, breadth is spraying. A test pins this down:
ten users with six failures each does **not** trigger the spray rule.

## Tech stack

- Python 3.10+ (developed and tested on 3.12), standard library only
  (`argparse`, `dataclasses`, `datetime`, `ipaddress`, `json`, `unittest`)
- No external packages, no network access, no database

## Setup

```bash
git clone https://github.com/jaydoshi2510/security-log-monitor.git
cd security-log-monitor
python3 --version   # 3.10 or newer; nothing else to install
```

## Usage

Run it against the bundled simulated log:

```bash
python3 -m security_log_monitor samples/sample_auth.log
```

Real output from that command (the sample contains normal daytime traffic
plus a spray, a brute-force burst, and an off-hours success after
failures):

```text
Security Auth-Log Monitor
=========================

Summary
-------
Events parsed:      63 (19 success, 44 failure)
Malformed lines:    0
Unique users:       21
Unique source IPs:  22
Time range (UTC):   2026-12-18T08:03:11Z to 2026-12-19T02:49:03Z
Alerts:             4 (3 high, 1 medium, 0 low)

Alerts
------
1. [HIGH] password_spraying
   203.0.113.78 failed logins against 12 distinct users within 15 minutes
   User: (multiple)  Source IP: 203.0.113.78
   Evidence: 15 event(s), first 2026-12-18 11:20:05 UTC, last 2026-12-18 11:29:06 UTC
   Users targeted: alice.morgan, ben.okafor, carla.diaz, david.kim, emma.wilson, frank.haddad, grace.liu, henry.ford, irene.petrova, james.owen, kira.tanaka, liam.murphy
2. [HIGH] brute_force
   18 failed logins for 'r.patel' from 203.0.113.45 within 10 minutes
   User: r.patel  Source IP: 203.0.113.45
   Evidence: 18 event(s), first 2026-12-18 14:02:10 UTC, last 2026-12-18 14:08:07 UTC
3. [HIGH] success_after_many_failures
   's.nguyen' logged in from 203.0.113.120 after 7 failures in the previous 30 minutes
   User: s.nguyen  Source IP: 203.0.113.120
   Evidence: 8 event(s), first 2026-12-19 02:41:12 UTC, last 2026-12-19 02:49:03 UTC
4. [MEDIUM] off_hours_login
   's.nguyen' logged in from 203.0.113.120 at 02:49 UTC, outside business hours (06:00-22:00 UTC)
   User: s.nguyen  Source IP: 203.0.113.120
   Evidence: 1 event(s), first 2026-12-19 02:49:03 UTC, last 2026-12-19 02:49:03 UTC
```

Because high-severity alerts were found, the process exits with code `1`.

### More options

```bash
# JSON report (summary + alerts with full evidence details)
python3 -m security_log_monitor samples/sample_auth.log --json

# Read from stdin
cat samples/sample_auth.log | python3 -m security_log_monitor -

# Tune thresholds / business hours
python3 -m security_log_monitor samples/sample_auth.log \
    --brute-threshold 5 --brute-window-minutes 5 \
    --spray-threshold-users 6 \
    --business-start-hour 7 --business-end-hour 19

# Suppress alerts for a known on-call user or admin jump host
python3 -m security_log_monitor samples/sample_auth.log \
    --allow-user s.nguyen --allow-ip 203.0.113.78

# Report only, never fail the calling script
python3 -m security_log_monitor samples/sample_auth.log --fail-on never

python3 -m security_log_monitor --help
```

### Log format

One event per line: an ISO-8601 timestamp followed by space-separated
`key=value` fields. `user`, `ip`, and `result` (`success`/`failure`) are
required; `service` defaults to `unknown`; extra fields are ignored.

```text
2026-12-18T09:15:02Z user=alice.morgan ip=198.51.100.24 result=success service=ssh
```

Timestamps with offsets are converted to UTC; naive timestamps are assumed
to be UTC. Lines starting with `#` are comments.

## Tests

53 unit tests (parser edge cases, every detector including
below-threshold and spread-out-over-time negatives, and CLI behaviour
including JSON output and exit codes):

```bash
python3 -m unittest discover -s tests -v
# Ran 53 tests in 0.021s
# OK
```

## Project structure

```text
security-log-monitor/
├── security_log_monitor/
│   ├── __init__.py      # public API exports
│   ├── __main__.py      # python -m security_log_monitor
│   ├── parser.py        # log line -> AuthEvent, malformed-line counting
│   ├── detector.py      # DetectorConfig, Alert, the four detectors
│   └── cli.py           # argparse CLI, text/JSON reports, exit codes
├── samples/
│   └── sample_auth.log  # simulated log: normal traffic + 3 attack patterns
├── tests/
│   ├── test_parser.py
│   ├── test_detector.py
│   └── test_cli.py
├── LICENSE
└── README.md
```

## What this demonstrates

- Translating security concepts (brute force vs. password spraying vs.
  success-after-failures) into precise, testable detection logic -
  including *why* a per-account rule cannot catch spraying
- Sliding-window analysis over time-sorted events with deterministic
  alert output
- Defensive parsing: validating IPs and timestamps, tolerating extra
  fields, and counting malformed lines instead of crashing
- CLI design for automation: JSON output, configurable thresholds, and
  exit codes a script or CI job can act on
- Test discipline: positive, boundary, and negative cases per detector
  (e.g. failures spread too thin over time must **not** alert)

It does not demonstrate production SIEM/SOC work, log ingestion at scale,
or incident response, those need real infrastructure and data this
learning project intentionally does not use.

## Limitations and future improvements

- **One input format.** Real environments emit syslog, Windows Event Log,
  cloud audit trails, etc. A format-adapter layer (or a `--format` flag)
  would be the first extension.
- **No baselining.** Thresholds are fixed numbers, not learned from each
  user's normal behaviour, so a legitimate admin working nights would
  alert every night. Per-user baselines are the standard next step. A simple
  `--allow-ip` / `--allow-user` allowlist is included, but it is a
  blunt on/off switch, not a learned baseline.
- **Business hours are UTC-only**, not per-user local time.
- **Batch, not streaming.** The whole file is parsed and sorted in memory;
  a tail/follow mode with incremental window state would suit live logs.
- **No enrichment or response.** No GeoIP/reputation lookups, no
  impossible-travel check, no alerting integrations (email/webhook) -
  the JSON output is the hand-off point for those.
- **Severity is rule-based**, not risk-scored across combined signals
  (e.g. off-hours + spray source + success should compound).

## License

MIT, see [LICENSE](LICENSE). Copyright © 2026 Jay Doshi.
