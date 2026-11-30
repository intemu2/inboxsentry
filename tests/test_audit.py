import os
import tempfile
import unittest

from inboxsentry.audit import AuditTrail


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def test_chain_verifies_after_appends(self):
        trail = AuditTrail(self.path)
        trail.append("run.start", {"run_id": "r1"})
        trail.append("tool.result", {"ok": True})
        trail.append("run.stop", {"status": "done"})

        ok, bad_seq, count = AuditTrail.verify_file(self.path)
        self.assertTrue(ok)
        self.assertIsNone(bad_seq)
        self.assertEqual(count, 3)

    def test_tampering_detected(self):
        trail = AuditTrail(self.path)
        trail.append("run.start", {"run_id": "r1"})
        trail.append("tool.result", {"ok": True})
        trail.append("run.stop", {"status": "done"})

        with open(self.path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        lines[1] = lines[1].replace('"ok": true', '"ok": false')
        with open(self.path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        ok, bad_seq, count = AuditTrail.verify_file(self.path)
        self.assertFalse(ok)
        self.assertEqual(bad_seq, 1)
        self.assertEqual(count, 2)

    def test_empty_and_missing_file(self):
        ok, bad_seq, count = AuditTrail.verify_file(self.path)
        self.assertTrue(ok)
        self.assertIsNone(bad_seq)
        self.assertEqual(count, 0)

        open(self.path, "w", encoding="utf-8").close()
        ok, bad_seq, count = AuditTrail.verify_file(self.path)
        self.assertTrue(ok)
        self.assertIsNone(bad_seq)
        self.assertEqual(count, 0)
