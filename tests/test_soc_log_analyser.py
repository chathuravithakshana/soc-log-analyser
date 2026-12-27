import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from soc_log_analyser.parser import AuthEvent, parse_line
from soc_log_analyser.detectors import (
    detect_brute_force, detect_off_hours_new_ip,
    detect_password_spraying, detect_success_after_failures,
)

BASE = datetime(2026, 12, 20, 10, 0, 0)

def event(minutes, result, username, ip):
    return AuthEvent(BASE + timedelta(minutes=minutes), result, username, ip)

class ParserTests(unittest.TestCase):
    def test_parses_accepted_login(self):
        e = parse_line("Dec 18 09:41:30 host sshd[1]: Accepted password for aino from 10.0.0.1 port 22 ssh2")
        self.assertEqual(e.result, "accepted")
        self.assertEqual(e.username, "aino")
        self.assertFalse(e.invalid_user)

    def test_parses_invalid_user(self):
        e = parse_line("Dec 20 02:10:00 host sshd[1]: Failed password for invalid user root from 10.0.0.2 port 22 ssh2")
        self.assertEqual(e.username, "root")
        self.assertTrue(e.invalid_user)

    def test_rejects_garbage(self):
        self.assertIsNone(parse_line("not a log line"))

class DetectorTests(unittest.TestCase):
    def test_brute_force_detected(self):
        events = [event(i, "failed", "root", "10.0.0.2") for i in range(12)]
        self.assertEqual(len(detect_brute_force(events)), 1)

    def test_few_failures_not_brute_force(self):
        events = [event(i, "failed", "aino", "10.0.0.1") for i in range(3)]
        self.assertEqual(detect_brute_force(events), [])

    def test_success_after_failures(self):
        events = [event(i, "failed", "aino", "10.0.0.3") for i in range(6)]
        events.append(event(10, "accepted", "aino", "10.0.0.3"))
        findings = detect_success_after_failures(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")

    def test_password_spraying(self):
        users = ["aino", "matti", "pekka", "sanna", "juhani", "liisa"]
        events = [event(i * 4, "failed", u, "10.0.0.4") for i, u in enumerate(users)]
        self.assertEqual(len(detect_password_spraying(events)), 1)

    def test_off_hours_new_ip(self):
        events = [
            AuthEvent(datetime(2026, 12, 20, 10, 0), "accepted", "matti", "10.0.0.1"),
            AuthEvent(datetime(2026, 12, 21, 3, 47), "accepted", "matti", "10.0.0.9"),
        ]
        self.assertEqual(len(detect_off_hours_new_ip(events)), 1)

    def test_off_hours_known_ip_ok(self):
        events = [
            AuthEvent(datetime(2026, 12, 20, 10, 0), "accepted", "matti", "10.0.0.1"),
            AuthEvent(datetime(2026, 12, 21, 3, 47), "accepted", "matti", "10.0.0.1"),
        ]
        self.assertEqual(detect_off_hours_new_ip(events), [])

if __name__ == "__main__":
    unittest.main()
