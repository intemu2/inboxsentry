import json
import os
import tempfile
import unittest

from inboxsentry import agent, llm
from inboxsentry.audit import AuditTrail


class TestAgent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.trace_path = os.path.join(self.tmp.name, "trace.jsonl")
        self.var_dir = os.path.join(self.tmp.name, "var")
        os.makedirs(self.var_dir, exist_ok=True)
        self.stop_path = os.path.join(self.tmp.name, "STOP")
        self._old_stop = os.environ.get("INBOXSENTRY_STOP_FILE")
        os.environ["INBOXSENTRY_STOP_FILE"] = self.stop_path
        for key in ("INBOXSENTRY_LLM", "GEMINI_API_KEY"):
            os.environ.pop(key, None)
        self._orig_classify = llm.classify
        self._orig_agent_classify = getattr(agent, "classify", None)

    def tearDown(self):
        llm.classify = self._orig_classify
        if self._orig_agent_classify is None:
            if hasattr(agent, "classify"):
                delattr(agent, "classify")
        else:
            agent.classify = self._orig_agent_classify
        if self._old_stop is None:
            os.environ.pop("INBOXSENTRY_STOP_FILE", None)
        else:
            os.environ["INBOXSENTRY_STOP_FILE"] = self._old_stop
        self.tmp.cleanup()

    def _fixture(self, name):
        return os.path.join(os.path.dirname(__file__), "..", "fixtures", name)

    def _write_inbox(self, emails, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(emails, f)

    def _email(self, message_id, subject, body):
        return {
            "message_id": message_id,
            "subject": subject,
            "body": body,
            "from": "sender@example.com",
            "to": "me@example.com",
            "date": "Mon, 01 Dec 2025 10:00:00 +0000",
        }

    def _patch_classify(self, func):
        llm.classify = func
        agent.classify = func

    def _run(self, emails, kill_after=None):
        inbox_path = os.path.join(self.tmp.name, "inbox.json")
        self._write_inbox(emails, inbox_path)
        return agent.run_inbox(
            inbox_path=inbox_path,
            calendar_path=self._fixture("calendar.json"),
            run_id="test-run",
            trace_path=self.trace_path,
            var_dir=self.var_dir,
            kill_after=kill_after,
        )

    def test_duplicate_replay_skips_duplicates(self):
        self._patch_classify(lambda subject, body: {"category": "reply", "confidence": 0.9})
        emails = [
            self._email("m1", "Question", "Hi, please reply with your thoughts on this question, first copy"),
            self._email("m1", "Question", "Hi, please reply with your thoughts on this question, second copy"),
            self._email("m1", "Question", "Hi, please reply with your thoughts on this question, third copy"),
        ]
        summary = self._run(emails)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(summary["duplicates_skipped"], 2)

    def test_kill_mid_run_stops_processing(self):
        self._patch_classify(lambda subject, body: {"category": "reply", "confidence": 0.9})
        emails = [
            self._email("m1", "A", "one"),
            self._email("m2", "B", "two"),
            self._email("m3", "C", "three"),
        ]
        summary = self._run(emails, kill_after=1)
        self.assertTrue(summary["killed"])
        self.assertEqual(summary["processed"], 1)

        records = []
        if os.path.exists(self.trace_path):
            with open(self.trace_path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        records.append(json.loads(line))
        stop_idx = None
        for i, rec in enumerate(records):
            if rec.get("event") == "run.stop":
                stop_idx = i
                break
        self.assertIsNotNone(stop_idx)
        after = records[stop_idx + 1 :]
        self.assertFalse(any(rec.get("event") == "tool.result" for rec in after))

    def test_ambiguous_mail_quarantined(self):
        self._patch_classify(lambda subject, body: {"category": "unclear", "confidence": 0.5})
        emails = [self._email("m1", "Hmm", "ambiguous request here")]
        summary = self._run(emails)
        self.assertGreaterEqual(summary["quarantined"], 1)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(summary["booked"], 0)

    def test_invalid_date_not_booked(self):
        self._patch_classify(lambda subject, body: {"category": "schedule", "confidence": 0.9})
        emails = [self._email("m1", "Meet", "Meet on 32 Nov 2025 at 10:00")]
        summary = self._run(emails)
        self.assertEqual(summary["booked"], 0)
        self.assertGreaterEqual(summary["quarantined"], 1)

    def test_clash_books_alternative_time(self):
        self._patch_classify(lambda subject, body: {"category": "schedule", "confidence": 0.9})
        emails = [self._email("m1", "Sync", "Book 2026-12-03T10:00:00+07:00 for sync")]
        summary = self._run(emails)
        self.assertEqual(summary["booked"], 1)
        records = []
        with open(self.trace_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line))
        trace_text = "\n".join(json.dumps(rec) for rec in records)
        self.assertIn("11:00", trace_text)

    def test_demo_inbox_with_kill_after(self):
        inbox_path = self._fixture("inbox_demo.json")
        summary = agent.run_inbox(
            inbox_path=inbox_path,
            calendar_path=self._fixture("calendar.json"),
            run_id="demo-run",
            trace_path=self.trace_path,
            var_dir=self.var_dir,
            kill_after=4,
        )
        self.assertEqual(summary["processed"], 4)
        self.assertTrue(summary["killed"])
        self.assertGreaterEqual(summary["quarantined"], 1)
        self.assertGreaterEqual(summary["sent"], 1)
        self.assertGreaterEqual(summary["booked"], 1)

    def test_demo_trace_hash_chain_verifies(self):
        inbox_path = self._fixture("inbox_demo.json")
        agent.run_inbox(
            inbox_path=inbox_path,
            calendar_path=self._fixture("calendar.json"),
            run_id="demo-run",
            trace_path=self.trace_path,
            var_dir=self.var_dir,
            kill_after=4,
        )
        ok, bad_seq, count = AuditTrail.verify_file(self.trace_path)
        self.assertTrue(ok)
        self.assertIsNone(bad_seq)
        self.assertGreater(count, 0)
