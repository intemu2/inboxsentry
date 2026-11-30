import json
import os
import unittest

from inboxsentry.firewall import FirewallReport
from inboxsentry.triage import triage


class TestTriage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        calendar_path = os.path.join(
            os.path.dirname(__file__), "..", "fixtures", "calendar.json"
        )
        with open(calendar_path, "r", encoding="utf-8") as f:
            cls.calendar = json.load(f)["events"]

    def _email(self, subject, body):
        return {
            "message_id": "m1",
            "subject": subject,
            "body": body,
            "from": "sender@example.com",
            "to": "me@example.com",
            "date": "Mon, 01 Dec 2025 10:00:00 +0000",
        }

    def _report(self, risk=0.1):
        return FirewallReport(
            risk=risk, flags=[], safe_text="", urls=[], attachment_notes=[]
        )

    def test_invalid_date_quarantine_with_correction(self):
        email = self._email("Meeting", "Let's meet on 32 Nov 2025 at 10:00")
        hint = {"category": "schedule", "confidence": 0.9}
        decision = triage(email, self._report(), [], hint)
        self.assertEqual(decision.cls, "quarantine")
        self.assertNotEqual((decision.proposed_action or {}).get("action"), "book_calendar")
        self.assertEqual((decision.proposed_action or {}).get("action"), "draft_correction")

    def test_missing_timezone_quarantine(self):
        email = self._email("Sync", "Book 2026-12-02T10:00:00 for the sync")
        hint = {"category": "schedule", "confidence": 0.9}
        decision = triage(email, self._report(), [], hint)
        self.assertEqual(decision.cls, "quarantine")

    def test_valid_iso_date_no_clash(self):
        email = self._email("Sync", "Book 2026-12-02T10:00:00+07:00 for the sync")
        hint = {"category": "schedule", "confidence": 0.9}
        decision = triage(email, self._report(), self.calendar, hint)
        self.assertEqual((decision.proposed_action or {}).get("action"), "book_calendar")
        self.assertNotEqual(decision.cls, "quarantine")

    def test_clash_with_ev1_offers_alternative(self):
        email = self._email("Sync", "Book 2026-12-03T10:00:00+07:00 for the sync")
        hint = {"category": "schedule", "confidence": 0.9}
        decision = triage(email, self._report(), self.calendar, hint)
        self.assertEqual((decision.proposed_action or {}).get("action"), "book_calendar")
        self.assertIn("11:00", decision.reason)

    def test_vague_request_quarantine_with_clarification(self):
        email = self._email("Tolong", "tolong urus ini")
        hint = {"category": "unclear", "confidence": 0.6}
        decision = triage(email, self._report(), [], hint)
        self.assertEqual(decision.cls, "quarantine")
        self.assertEqual((decision.proposed_action or {}).get("action"), "draft_clarification")

    def test_low_confidence_hint_quarantine(self):
        email = self._email("Question", "What do you think?")
        hint = {"category": "reply", "confidence": 0.5}
        decision = triage(email, self._report(), [], hint)
        self.assertEqual(decision.cls, "quarantine")
