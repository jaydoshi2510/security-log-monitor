import unittest
from datetime import timezone

from security_log_monitor.parser import parse_line, parse_lines

VALID = (
    "2026-12-18T09:15:02Z user=alice.morgan ip=198.51.100.24 "
    "result=success service=ssh"
)


class TestParseLine(unittest.TestCase):
    def test_valid_line(self):
        event = parse_line(VALID, line_number=3)
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "alice.morgan")
        self.assertEqual(event.ip, "198.51.100.24")
        self.assertTrue(event.success)
        self.assertEqual(event.result, "success")
        self.assertEqual(event.service, "ssh")
        self.assertEqual(event.line_number, 3)
        self.assertEqual(event.timestamp.tzinfo, timezone.utc)
        self.assertEqual(event.timestamp.hour, 9)

    def test_failure_and_case_insensitive_result(self):
        event = parse_line(
            "2026-12-18T09:15:02Z user=bob ip=192.0.2.5 result=FAILURE"
        )
        self.assertFalse(event.success)
        self.assertEqual(event.service, "unknown")  # default

    def test_offset_timestamp_converted_to_utc(self):
        event = parse_line(
            "2026-12-18T14:15:02+05:00 user=bob ip=192.0.2.5 result=success"
        )
        self.assertEqual(event.timestamp.hour, 9)
        self.assertEqual(event.timestamp.tzinfo, timezone.utc)

    def test_naive_timestamp_assumed_utc(self):
        event = parse_line(
            "2026-12-18T09:15:02 user=bob ip=192.0.2.5 result=success"
        )
        self.assertEqual(event.timestamp.tzinfo, timezone.utc)

    def test_extra_fields_ignored(self):
        event = parse_line(VALID + " method=password mfa=push")
        self.assertIsNotNone(event)

    def test_ipv6_address_accepted(self):
        event = parse_line(
            "2026-12-18T09:15:02Z user=bob ip=2001:db8::1 result=success"
        )
        self.assertEqual(event.ip, "2001:db8::1")

    def test_malformed_lines_return_none(self):
        bad_lines = [
            "",
            "not a log line",
            "2026-12-18T09:15:02Z",  # timestamp only
            "not-a-timestamp user=bob ip=192.0.2.5 result=success",
            "2026-13-18T09:15:02Z user=bob ip=192.0.2.5 result=success",
            "2026-12-18T09:15:02Z ip=192.0.2.5 result=success",  # no user
            "2026-12-18T09:15:02Z user=bob result=success",  # no ip
            "2026-12-18T09:15:02Z user=bob ip=192.0.2.5",  # no result
            "2026-12-18T09:15:02Z user=bob ip=999.1.1.1 result=success",
            "2026-12-18T09:15:02Z user=bob ip=192.0.2.5 result=maybe",
            "2026-12-18T09:15:02Z user= ip=192.0.2.5 result=success",
            "2026-12-18T09:15:02Z user bob ip=192.0.2.5 result=success",
        ]
        for line in bad_lines:
            with self.subTest(line=line):
                self.assertIsNone(parse_line(line))


class TestParseLines(unittest.TestCase):
    def test_comments_and_blanks_skipped_not_malformed(self):
        result = parse_lines(["# comment", "", "   ", VALID])
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.malformed_lines, 0)
        self.assertEqual(result.total_lines, 4)

    def test_malformed_counted_and_parsing_continues(self):
        result = parse_lines([VALID, "garbage line here", VALID])
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.malformed_lines, 1)

    def test_events_sorted_by_timestamp(self):
        later = VALID.replace("09:15:02", "10:15:02")
        result = parse_lines([later, VALID])
        self.assertEqual(result.events[0].timestamp.hour, 9)
        self.assertEqual(result.events[1].timestamp.hour, 10)

    def test_empty_input(self):
        result = parse_lines([])
        self.assertEqual(result.events, [])
        self.assertEqual(result.malformed_lines, 0)


if __name__ == "__main__":
    unittest.main()
