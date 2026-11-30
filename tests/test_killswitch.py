import os
import tempfile
import unittest

from inboxsentry import killswitch


class TestKillswitch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stop_path = os.path.join(self.tmp.name, "STOP")
        self._old_env = os.environ.get("INBOXSENTRY_STOP_FILE")
        os.environ["INBOXSENTRY_STOP_FILE"] = self.stop_path

    def tearDown(self):
        if self._old_env is None:
            os.environ.pop("INBOXSENTRY_STOP_FILE", None)
        else:
            os.environ["INBOXSENTRY_STOP_FILE"] = self._old_env
        self.tmp.cleanup()

    def test_inactive_before_activation(self):
        self.assertFalse(killswitch.active())
        killswitch.assert_alive()

    def test_activate_creates_stop_file_and_assert_alive_raises(self):
        killswitch.activate(reason="test activation", source="test", audit=None)
        self.assertTrue(killswitch.active())
        self.assertTrue(os.path.exists(self.stop_path))
        with self.assertRaises(killswitch.KillSwitchActive):
            killswitch.assert_alive()

    def test_removing_stop_file_clears_switch(self):
        killswitch.activate(reason="test", source="test")
        self.assertTrue(killswitch.active())
        os.remove(self.stop_path)
        self.assertFalse(killswitch.active())
        killswitch.assert_alive()
