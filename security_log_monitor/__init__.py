"""Security auth-log monitor — a portfolio/learning detection project.

Parses a simple key=value authentication log format and applies four
transparent, rule-based detectors: brute force, password spraying,
success-after-many-failures, and off-hours successful logins.

This demonstrates detection logic on simulated data. It is not a
production SIEM and does not represent SOC operations experience.
"""

from .detector import Alert, DetectorConfig, detect_all
from .parser import AuthEvent, ParseResult, parse_lines

__version__ = "1.0.0"

__all__ = [
    "Alert",
    "AuthEvent",
    "DetectorConfig",
    "ParseResult",
    "detect_all",
    "parse_lines",
    "__version__",
]
