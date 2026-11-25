#!/usr/bin/env python3
"""Preview the chat UI locally against a deployed stage (PROJECT_SPEC.md P13.4).

Serves src/gateway/static/index.html on http://127.0.0.1:8787 and proxies /api/chat to
the API Gateway path with the key from .env (the key never reaches the browser).

  python scripts/ui_dev.py --as aigw-finance

`--as` only changes the identity shown in the header: the API key path deliberately
ignores identity, so the base DLP policy applies. Group policies take effect behind
Verified Access.
"""

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from chat import send  # noqa: E402

UI = ROOT / "src" / "gateway" / "static" / "index.html"


def make_handler(groups: list[str]):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, ctype: str = "application/json"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if self.path in ("/", "/index.html"):
                self._send(200, UI.read_bytes(), "text/html; charset=utf-8")
            elif self.path == "/api/me":
                me = {"user_name": "local-preview", "groups": groups}
                self._send(200, json.dumps(me).encode())
            else:
                self._send(404, b'{"error":"not_found"}')

        def do_POST(self):  # noqa: N802
            if self.path != "/api/chat":
                return self._send(404, b'{"error":"not_found"}')
            length = int(self.headers.get("Content-Length", 0))
            try:
                prompt = json.loads(self.rfile.read(length) or b"{}").get("prompt", "")
            except json.JSONDecodeError:
                return self._send(400, b'{"error":"bad_request"}')
            status, raw = send(prompt, "ui-preview")
            self._send(status, raw.encode())

        def log_message(self, fmt, *args):
            sys.stderr.write(f"{self.command} {self.path} -> {args[1] if len(args) > 1 else ''}\n")

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--as", dest="groups", action="append", default=[], help="group to display")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.groups))
    print(f"UI preview on http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
