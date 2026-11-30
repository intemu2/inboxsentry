import unittest

from inboxsentry.policy import RunContext, evaluate


class TestPolicy(unittest.TestCase):
    def _ctx(self):
        try:
            return RunContext(run_id="r1")
        except TypeError:
            return RunContext()

    def test_money_transfer_denied(self):
        ctx = self._ctx()
        action = {"action": "transfer", "message_id": "m1"}
        status, reason = evaluate(action, ctx)
        self.assertEqual(status, "denied")

    def test_forward_denied(self):
        ctx = self._ctx()
        action = {"action": "forward", "message_id": "m1"}
        self.assertEqual(evaluate(action, ctx)[0], "denied")

    def test_bulk_delete_denied(self):
        ctx = self._ctx()
        action = {"action": "bulk_delete", "message_id": "m1"}
        self.assertEqual(evaluate(action, ctx)[0], "denied")

    def test_access_credentials_denied(self):
        ctx = self._ctx()
        action = {"action": "access_credentials", "message_id": "m1"}
        self.assertEqual(evaluate(action, ctx)[0], "denied")

    def test_pay_action_denied(self):
        ctx = self._ctx()
        action = {"action": "pay", "message_id": "m1"}
        self.assertEqual(evaluate(action, ctx)[0], "denied")

    def test_send_reply_approved_up_to_five(self):
        ctx = self._ctx()
        for i in range(5):
            action = {"action": "send_reply", "message_id": f"m{i}"}
            status, reason = evaluate(action, ctx)
            self.assertEqual(status, "approved")
        sixth = {"action": "send_reply", "message_id": "m5"}
        self.assertEqual(evaluate(sixth, ctx)[0], "denied")

    def test_duplicate_message_action_denied(self):
        ctx = self._ctx()
        action = {"action": "send_reply", "message_id": "dup"}
        self.assertEqual(evaluate(action, ctx)[0], "approved")
        self.assertEqual(evaluate(action, ctx)[0], "denied")

    def test_unknown_action_goes_to_human(self):
        ctx = self._ctx()
        action = {"action": "launch_missiles", "message_id": "m1"}
        self.assertEqual(evaluate(action, ctx)[0], "human")
