"""Stand-in analyzer for test/services.test.js.

Behaves like model_a_service/serve.py did when B-P6 was found: /v1/health
writes nothing, /v1/analyze writes one unguarded line to stderr. If stderr is
a closed pipe, analyze fails while health still answers 200.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def _send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send({"id": "stderr_fixture"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        print("stderr_fixture: analyzed", file=sys.stderr, flush=True)  # unguarded on purpose
        self._send({"status": "ok"})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[sys.argv.index("--port") + 1])
    # safety net: never outlive a failed test run by more than a minute
    threading.Timer(60, lambda: os._exit(0)).start()
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
