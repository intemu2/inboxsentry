import os
import unittest

from inboxsentry import llm


class TestLLM(unittest.TestCase):
    def setUp(self):
        self._old_env = {}
        for key in ("INBOXSENTRY_LLM", "GEMINI_API_KEY"):
            self._old_env[key] = os.environ.pop(key, None)

    def tearDown(self):
        for key, value in self._old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_bulk_newsletter_ignore(self):
        result = llm.classify(
            "Weekly digest",
            "You are subscribed to our newsletter. Unsubscribe here if you no longer want updates.",
        )
        self.assertEqual(result["category"], "ignore")
        self.assertAlmostEqual(result["confidence"], 0.8)

    def test_reply_by_friday_is_reply_not_schedule(self):
        result = llm.classify(
            "Q3 report draft",
            "please reply with your thoughts on the Q3 report draft by Friday",
        )
        self.assertEqual(result["category"], "reply")

    def test_iso_date_meeting_is_schedule(self):
        result = llm.classify(
            "Meeting",
            "book a meeting on 2026-12-02T10:00:00+07:00",
        )
        self.assertEqual(result["category"], "schedule")
