import os
import json
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from datetime import datetime, timezone
from . import killswitch, audit


def serve(host="127.0.0.1", port=8765, trace_path=None, var_dir="var"):
    stop_file = os.environ.get("INBOXSENTRY_STOP_FILE", "STOP")
    var_dir = var_dir or "var"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _json(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body.encode())

        def _counts(self):
            counts = {}
            if trace_path and os.path.exists(trace_path):
                try:
                    with open(trace_path, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                ev = json.loads(line)
                            except Exception:
                                continue
                            et = ev.get("event")
                            if et:
                                counts[et] = counts.get(et, 0) + 1
                except Exception:
                    pass
            return counts

        def _qcount(self):
            path = os.path.join(var_dir, "quarantine.json")
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, (list, dict)):
                        return len(data)
            except Exception:
                pass
            return 0

        def _hcount(self):
            path = os.path.join(var_dir, "human_queue.json")
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, (list, dict)):
                        return len(data)
            except Exception:
                pass
            return 0

        def do_GET(self):
            if self.path == "/":
                counts = self._counts()
                rows = "".join(
                    f"<tr><td>{k}</td><td>{v}</td></tr>"
                    for k, v in sorted(counts.items())
                )
                if not rows:
                    rows = '<tr><td colspan="2">no runs yet</td></tr>'
                killed = killswitch.active()
                html = (
                    "<!doctype html><html><head><title>InboxSentry Monitor</title></head>"
                    f"<body><h1>InboxSentry Monitor</h1>"
                    f"<p>Kill status: <b>{'STOPPED' if killed else 'ACTIVE'}</b> "
                    f"(stop file: {stop_file})</p>"
                    "<h2>Run counts</h2>"
                    '<table border="1"><tr><th>event</th><th>count</th></tr>'
                    f"{rows}</table>"
                    f"<p>Quarantined: {self._qcount()} | Human queue: {self._hcount()}</p>"
                    "<p>Budget: max 5 sends/run, $0</p>"
                    "</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(html.encode())
            elif self.path == "/heartbeat":
                status = "killed" if killswitch.active() else "alive"
                body = json.dumps(
                    {"status": status, "ts": datetime.now(timezone.utc).isoformat()}
                )
                self._json(200, body)
            else:
                self.send_error(404)

        def do_POST(self):
            if self.path == "/kill":
                killswitch.activate(reason="http /kill", source="http")
                if trace_path:
                    try:
                        audit.AuditTrail(trace_path).append(
                            "kill.active", {"source": "http"}
                        )
                    except Exception:
                        pass
                self._json(200, json.dumps({"killed": True}))
            else:
                self.send_error(404)

    server = ThreadingHTTPServer((host, port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
