"""
tests/test_rules.py - small tests to prove the rules work.
Run from the main folder:  python -m unittest tests.test_rules -v
"""

import unittest

from detection.rules import failed_logins, success_after_failures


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


if __name__ == "__main__":
    unittest.main()
