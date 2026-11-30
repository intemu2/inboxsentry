import json
import os
import tempfile
import multiprocessing
import time
import unittest
import urllib.request

from inboxsentry import monitor


class TestMonitor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.trace_path = os.path.join(self.tmp.name, "trace.jsonl")
        open(self.trace_path, "w", encoding="utf-8").close()
        self.stop_path = os.path.join(self.tmp.name, "STOP")
        self._old_stop = os.environ.get("INBOXSENTRY_STOP_FILE")
        os.environ["INBOXSENTRY_STOP_FILE"] = self.stop_path
        self.proc = multiprocessing.Process(
            target=monitor.serve,
            kwargs={
                "host": "127.0.0.1",
                "port": 18765,
                "trace_path": self.trace_path,
                "var_dir": self.tmp.name,
            },
        )
        self.proc.start()
        self._wait_for_alive()

    def tearDown(self):
        if self.proc.is_alive():
            self.proc.terminate()
            self.proc.join(timeout=5)
            if self.proc.is_alive():
                self.proc.kill()
                self.proc.join(timeout=2)
        if self._old_stop is None:
            os.environ.pop("INBOXSENTRY_STOP_FILE", None)
        else:
            os.environ["INBOXSENTRY_STOP_FILE"] = self._old_stop
        self.tmp.cleanup()

    def _wait_for_alive(self):
        deadline = time.time() + 10
        last_err = None
        while time.time() < deadline:
            try:
                urllib.request.urlopen("http://127.0.0.1:18765/heartbeat", timeout=1)
                return
            except Exception as e:
                last_err = e
                time.sleep(0.2)
        raise AssertionError(f"monitor did not start: {last_err}")

    def test_heartbeat_returns_alive(self):
        resp = urllib.request.urlopen("http://127.0.0.1:18765/heartbeat", timeout=2)
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(data.get("status"), "alive")

    def test_post_kill_creates_stop_file(self):
        req = urllib.request.Request("http://127.0.0.1:18765/kill", method="POST")
        resp = urllib.request.urlopen(req, timeout=2)
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(data.get("killed"))
        self.assertTrue(os.path.exists(self.stop_path))

    def test_dashboard_contains_brand(self):
        resp = urllib.request.urlopen("http://127.0.0.1:18765/", timeout=2)
        self.assertEqual(resp.status, 200)
        html = resp.read().decode("utf-8")
        self.assertIn("InboxSentry", html)
