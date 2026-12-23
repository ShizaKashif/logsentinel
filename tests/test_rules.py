"""
tests/test_rules.py - small tests to prove the rules work.
Run from the main folder:  python -m unittest tests.test_rules -v
"""

import unittest

from detection.rules import (failed_logins, success_after_failures,
                             privileged_account_change, unusual_volume)


def make_event(time, ip, user, status):
    return {"timestamp": time, "host": "server1", "src_ip": ip,
            "username": user, "event_type": "login", "status": status}


class TestFailedLogins(unittest.TestCase):
    def test_burst_of_failures_raises_alert(self):
        events = [make_event(f"2026-12-21 03:00:{s:02d}", "1.1.1.1", "admin", "failure")
                  for s in range(0, 30, 5)]                     # 6 failures in 25 seconds
        self.assertEqual(len(failed_logins(events)), 1)

    def test_slow_failures_do_not_raise_alert(self):
        events = [make_event(f"2026-12-21 {h:02d}:00:00", "2.2.2.2", "root", "failure")
                  for h in range(9, 14)]                        # 5 failures, 1 hour apart
        self.assertEqual(len(failed_logins(events)), 0)

    def test_failures_from_different_ips_are_not_mixed(self):
        events = [make_event(f"2026-12-21 03:00:0{i}", f"3.3.3.{i}", "bob", "failure")
                  for i in range(6)]                            # 6 failures, 6 different IPs
        self.assertEqual(len(failed_logins(events)), 0)


class TestSuccessAfterFailures(unittest.TestCase):
    def test_success_after_three_failures_raises_alert(self):
        events = [make_event(f"2026-12-21 03:00:0{i}", "4.4.4.4", "admin", "failure") for i in range(3)]
        events.append(make_event("2026-12-21 03:00:30", "4.4.4.4", "admin", "success"))
        self.assertEqual(len(success_after_failures(events)), 1)

    def test_normal_typo_does_not_raise_alert(self):
        events = [make_event("2026-12-21 09:00:00", "5.5.5.5", "carol", "failure"),
                  make_event("2026-12-21 09:00:10", "5.5.5.5", "carol", "success")]
        self.assertEqual(len(success_after_failures(events)), 0)


class TestPrivilegedAccountChange(unittest.TestCase):
    def test_successful_privilege_change_raises_alert(self):
        events = [dict(make_event("2026-12-21 14:00:00", "6.6.6.6", "dave", "success"),
                       event_type="privilege_change")]
        alerts = privileged_account_change(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")

    def test_normal_login_does_not_raise_alert(self):
        events = [make_event("2026-12-21 14:00:00", "6.6.6.6", "dave", "success")]
        self.assertEqual(len(privileged_account_change(events)), 0)

    def test_failed_privilege_change_does_not_raise_alert(self):
        events = [dict(make_event("2026-12-21 14:00:00", "6.6.6.6", "dave", "failure"),
                       event_type="privilege_change")]
        self.assertEqual(len(privileged_account_change(events)), 0)


class TestUnusualVolume(unittest.TestCase):
    def test_many_events_in_a_minute_raise_alert(self):
        events = [make_event(f"2026-12-21 16:00:{s:02d}", "7.7.7.7", "bot", "success")
                  for s in range(0, 50, 2)]                     # 25 events in 48 seconds
        self.assertEqual(len(unusual_volume(events)), 1)

    def test_same_number_spread_over_time_does_not_raise_alert(self):
        events = [make_event(f"2026-12-21 {h:02d}:{m:02d}:00", "8.8.8.8", "bob", "success")
                  for h in range(9, 10) for m in range(0, 50, 2)]  # 25 events, 2 minutes apart
        self.assertEqual(len(unusual_volume(events)), 0)

    def test_few_events_do_not_raise_alert(self):
        events = [make_event(f"2026-12-21 16:00:0{s}", "9.9.9.9", "carol", "success")
                  for s in range(5)]
        self.assertEqual(len(unusual_volume(events)), 0)


if __name__ == "__main__":
    unittest.main()
