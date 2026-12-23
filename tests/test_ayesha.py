import unittest

from detection.rules import privileged_account_change


class TestNewEventType(unittest.TestCase):
    def test_new_event_type_raises_alert(self):
        events = [{"timestamp": "2026-12-21 18:00:00", "host": "server1",
                   "src_ip": "6.6.6.6", "username": "zara",
                   "event_type": "password_reset_admin", "status": "success"}]
        self.assertEqual(len(privileged_account_change(events)), 1)


if __name__ == "__main__":
    unittest.main()