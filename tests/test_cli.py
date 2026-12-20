import io
import json
import tempfile
import unittest
from pathlib import Path

from security_log_monitor.cli import main

SAMPLE = (
    Path(__file__).resolve().parent.parent / "samples" / "sample_auth.log"
)

CLEAN_LOG = (
    "2026-12-18T09:00:00Z user=alice ip=198.51.100.24 "
    "result=success service=ssh\n"
    "2026-12-18T09:05:00Z user=bob ip=198.51.100.31 "
    "result=failure service=vpn\n"
    "2026-12-18T09:06:00Z user=bob ip=198.51.100.31 "
    "result=success service=vpn\n"
)


def run_cli(argv, stdin_text=""):
    out = io.StringIO()
    code = main(argv, stdin=io.StringIO(stdin_text), stdout=out)
    return code, out.getvalue()


class TestCliSampleLog(unittest.TestCase):
    def test_sample_log_finds_four_alerts_and_exits_1(self):
        code, output = run_cli([str(SAMPLE)])
        self.assertEqual(code, 1)  # high-severity alerts present
        self.assertIn("Alerts:             4 (3 high, 1 medium, 0 low)",
                      output)
        for rule in ("brute_force", "password_spraying",
                     "success_after_many_failures", "off_hours_login"):
            self.assertIn(rule, output)

    def test_sample_log_json(self):
        code, output = run_cli([str(SAMPLE), "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(output)
        self.assertEqual(payload["summary"]["parsed_events"], 63)
        self.assertEqual(payload["summary"]["malformed_lines"], 0)
        self.assertEqual(payload["summary"]["alerts_total"], 4)
        self.assertEqual(
            payload["summary"]["alerts_by_severity"],
            {"high": 3, "medium": 1, "low": 0},
        )
        rules = {alert["rule"] for alert in payload["alerts"]}
        self.assertEqual(
            rules,
            {"brute_force", "password_spraying",
             "success_after_many_failures", "off_hours_login"},
        )
        spray = next(a for a in payload["alerts"]
                     if a["rule"] == "password_spraying")
        self.assertEqual(spray["details"]["distinct_users"], 12)
        self.assertIsNone(spray["user"])


class TestCliBehaviour(unittest.TestCase):
    def test_clean_log_exits_0(self):
        code, output = run_cli(["-"], stdin_text=CLEAN_LOG)
        self.assertEqual(code, 0)
        self.assertIn("No alerts", output)

    def test_stdin_when_path_omitted(self):
        code, _ = run_cli([], stdin_text=CLEAN_LOG)
        self.assertEqual(code, 0)

    def test_fail_on_never_exits_0_despite_high_alerts(self):
        code, _ = run_cli([str(SAMPLE), "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_medium(self):
        night_only = (
            "2026-12-19T02:49:03Z user=s.nguyen ip=203.0.113.120 "
            "result=success service=ssh\n"
        )
        code, _ = run_cli(["-"], stdin_text=night_only)
        self.assertEqual(code, 0)  # medium only, default fail-on=high
        code, _ = run_cli(
            ["-", "--fail-on", "medium"], stdin_text=night_only
        )
        self.assertEqual(code, 1)

    def test_missing_file_exits_2(self):
        code, _ = run_cli(["/nonexistent/auth.log"])
        self.assertEqual(code, 2)

    def test_invalid_threshold_exits_2(self):
        code, _ = run_cli(["-", "--brute-threshold", "0"],
                          stdin_text=CLEAN_LOG)
        self.assertEqual(code, 2)

    def test_threshold_flags_change_results(self):
        # Raising every threshold above the sample's counts clears alerts
        # except the off-hours one, which has no count threshold.
        code, output = run_cli([
            str(SAMPLE), "--json",
            "--brute-threshold", "50",
            "--spray-threshold-users", "50",
            "--success-failure-threshold", "50",
        ])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["summary"]["alerts_total"], 1)
        self.assertEqual(payload["alerts"][0]["rule"], "off_hours_login")

    def test_temp_file_input_and_malformed_count(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False
        ) as handle:
            handle.write(CLEAN_LOG + "this line is broken\n")
            path = handle.name
        try:
            code, output = run_cli([path, "--json"])
        finally:
            Path(path).unlink()
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["summary"]["malformed_lines"], 1)
        self.assertEqual(payload["summary"]["parsed_events"], 3)


if __name__ == "__main__":
    unittest.main()
