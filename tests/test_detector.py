import unittest
from datetime import datetime, timedelta, timezone

from security_log_monitor.detector import (
    DetectorConfig,
    detect_all,
    detect_brute_force,
    detect_off_hours_logins,
    detect_password_spraying,
    detect_success_after_failures,
)
from security_log_monitor.parser import AuthEvent

BASE = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)


def event(minutes=0, user="alice", ip="203.0.113.10", success=False,
          service="ssh", base=BASE):
    return AuthEvent(
        timestamp=base + timedelta(minutes=minutes),
        user=user, ip=ip, success=success, service=service,
    )


def failures(count, step_minutes=0.5, **kwargs):
    return [event(minutes=i * step_minutes, **kwargs) for i in range(count)]


class TestBruteForce(unittest.TestCase):
    def test_burst_triggers_high_severity(self):
        alerts = detect_brute_force(failures(18), DetectorConfig())
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.rule, "brute_force")
        self.assertEqual(alert.severity, "high")
        self.assertEqual(alert.evidence_count, 18)
        self.assertEqual(alert.user, "alice")
        self.assertEqual(alert.first_seen, BASE)
        self.assertLess(alert.last_seen, BASE + timedelta(minutes=10))

    def test_at_threshold_is_medium(self):
        alerts = detect_brute_force(failures(8), DetectorConfig())
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_below_threshold_no_alert(self):
        self.assertEqual(detect_brute_force(failures(7), DetectorConfig()), [])

    def test_spread_out_failures_no_alert(self):
        # 12 failures, but one every 5 minutes: never 8 in any 10 minutes.
        events = failures(12, step_minutes=5)
        self.assertEqual(detect_brute_force(events, DetectorConfig()), [])

    def test_successes_do_not_count(self):
        events = failures(7) + [event(minutes=4, success=True)]
        self.assertEqual(detect_brute_force(events, DetectorConfig()), [])

    def test_grouped_per_user_and_ip(self):
        events = failures(6, user="alice") + failures(6, user="bob")
        self.assertEqual(detect_brute_force(events, DetectorConfig()), [])
        events = failures(6, ip="203.0.113.10") + failures(6, ip="203.0.113.11")
        self.assertEqual(detect_brute_force(events, DetectorConfig()), [])

    def test_configurable_threshold(self):
        config = DetectorConfig(brute_force_threshold=3)
        alerts = detect_brute_force(failures(3), config)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].details["threshold"], 3)


class TestPasswordSpraying(unittest.TestCase):
    def spray(self, users, per_user=1, ip="203.0.113.78"):
        events = []
        minute = 0.0
        for index in range(users):
            for _ in range(per_user):
                events.append(event(minutes=minute, user=f"user{index}", ip=ip))
                minute += 0.5
        return events

    def test_spray_triggers_alert(self):
        alerts = detect_password_spraying(self.spray(12), DetectorConfig())
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.rule, "password_spraying")
        self.assertEqual(alert.severity, "high")
        self.assertIsNone(alert.user)
        self.assertEqual(alert.details["distinct_users"], 12)
        self.assertEqual(len(alert.details["users_targeted"]), 12)
        self.assertEqual(alert.evidence_count, 12)

    def test_two_tries_each_still_spraying(self):
        alerts = detect_password_spraying(
            self.spray(9, per_user=2), DetectorConfig()
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")

    def test_below_user_threshold_no_alert(self):
        self.assertEqual(
            detect_password_spraying(self.spray(7), DetectorConfig()), []
        )

    def test_one_user_hammered_is_not_spraying(self):
        events = failures(20, user="alice", ip="203.0.113.78")
        self.assertEqual(
            detect_password_spraying(events, DetectorConfig()), []
        )

    def test_many_tries_per_user_is_not_spraying(self):
        # 10 users but 6 failures each: depth, not spray breadth.
        events = self.spray(10, per_user=6)
        self.assertEqual(
            detect_password_spraying(events, DetectorConfig()), []
        )

    def test_spread_over_time_no_alert(self):
        events = [
            event(minutes=i * 10, user=f"user{i}", ip="203.0.113.78")
            for i in range(12)
        ]
        self.assertEqual(
            detect_password_spraying(events, DetectorConfig()), []
        )


class TestSuccessAfterFailures(unittest.TestCase):
    def test_success_after_many_failures_is_high(self):
        events = failures(7) + [event(minutes=8, success=True)]
        alerts = detect_success_after_failures(events, DetectorConfig())
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].details["failures_before_success"], 7)
        self.assertEqual(alerts[0].evidence_count, 8)
        self.assertEqual(alerts[0].last_seen, BASE + timedelta(minutes=8))

    def test_few_failures_then_success_is_normal(self):
        events = failures(2) + [event(minutes=3, success=True)]
        self.assertEqual(
            detect_success_after_failures(events, DetectorConfig()), []
        )

    def test_old_failures_outside_window_ignored(self):
        events = failures(7, step_minutes=1)  # minutes 0..6
        events.append(event(minutes=90, success=True))
        self.assertEqual(
            detect_success_after_failures(events, DetectorConfig()), []
        )

    def test_different_ip_failures_do_not_count(self):
        events = failures(7, ip="203.0.113.99")
        events.append(event(minutes=8, ip="198.51.100.5", success=True))
        self.assertEqual(
            detect_success_after_failures(events, DetectorConfig()), []
        )

    def test_failures_after_success_do_not_count(self):
        events = [event(minutes=0, success=True)] + [
            event(minutes=i + 1) for i in range(7)
        ]
        self.assertEqual(
            detect_success_after_failures(events, DetectorConfig()), []
        )


class TestOffHours(unittest.TestCase):
    def at_hour(self, hour, success=True):
        base = datetime(2026, 12, 18, hour, 30, tzinfo=timezone.utc)
        return AuthEvent(timestamp=base, user="alice",
                         ip="203.0.113.10", success=success)

    def test_night_success_flagged_medium(self):
        alerts = detect_off_hours_logins([self.at_hour(2)], DetectorConfig())
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule, "off_hours_login")
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].details["hour_utc"], 2)

    def test_daytime_success_not_flagged(self):
        for hour in (6, 9, 17, 21):
            with self.subTest(hour=hour):
                self.assertEqual(
                    detect_off_hours_logins(
                        [self.at_hour(hour)], DetectorConfig()
                    ),
                    [],
                )

    def test_boundary_hours(self):
        self.assertEqual(
            len(detect_off_hours_logins([self.at_hour(22)], DetectorConfig())),
            1,
        )
        self.assertEqual(
            len(detect_off_hours_logins([self.at_hour(5)], DetectorConfig())),
            1,
        )

    def test_off_hours_failure_not_flagged(self):
        self.assertEqual(
            detect_off_hours_logins(
                [self.at_hour(2, success=False)], DetectorConfig()
            ),
            [],
        )

    def test_configurable_business_hours(self):
        config = DetectorConfig(business_start_hour=8, business_end_hour=18)
        alerts = detect_off_hours_logins([self.at_hour(7)], config)
        self.assertEqual(len(alerts), 1)


class TestDetectAll(unittest.TestCase):
    def test_normal_traffic_no_alerts(self):
        events = [
            event(minutes=i * 30, user=f"user{i}", ip="198.51.100.10",
                  success=True)
            for i in range(6)
        ]
        self.assertEqual(detect_all(events), [])

    def test_alerts_sorted_high_first(self):
        night = datetime(2026, 12, 19, 2, 41, tzinfo=timezone.utc)
        events = failures(18)  # brute force, high
        events += [
            AuthEvent(timestamp=night + timedelta(minutes=i), user="s.nguyen",
                      ip="203.0.113.120", success=False)
            for i in range(7)
        ]
        events.append(
            AuthEvent(timestamp=night + timedelta(minutes=8), user="s.nguyen",
                      ip="203.0.113.120", success=True)
        )
        alerts = detect_all(events)
        rules = [alert.rule for alert in alerts]
        self.assertEqual(
            rules,
            ["brute_force", "success_after_many_failures", "off_hours_login"],
        )
        self.assertEqual(alerts[-1].severity, "medium")

    def test_invalid_config_rejected(self):
        with self.assertRaises(ValueError):
            detect_all([], DetectorConfig(brute_force_threshold=0))
        with self.assertRaises(ValueError):
            detect_all(
                [], DetectorConfig(business_start_hour=22,
                                   business_end_hour=6)
            )

    def test_alert_to_dict_is_json_friendly(self):
        alert = detect_brute_force(failures(18), DetectorConfig())[0]
        data = alert.to_dict()
        self.assertEqual(data["rule"], "brute_force")
        self.assertTrue(data["first_seen"].endswith("Z"))
        self.assertEqual(data["evidence_count"], 18)


if __name__ == "__main__":
    unittest.main()
