"""Loopback browser interface for a single local Ledger session."""
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
from urllib.parse import unquote
import webbrowser

ROOT = Path(__file__).resolve().parent
MAX_BODY = 16 * 1024 * 1024
BAR = ('<nav aria-label="Report" style="margin-left:auto;display:flex;gap:14px;flex-wrap:wrap">'
       '<a style="color:white" href="../">Start screen</a>'
       '<a style="color:white" href="download.html" download="exposure-report.html">Save HTML</a>'
       '<a style="color:white" href="download.json" download="exposure-report.json">Save JSON</a></nav>')


class LocalApp(ThreadingHTTPServer):
    def __init__(self, run_audit, demo_report, render, formats):
        super().__init__(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.prefix = "/" + secrets.token_urlsafe(24) + "/"
        self.run_audit, self.demo_report, self.render = run_audit, demo_report, render
        self.formats = formats
        self.reports = OrderedDict()
        self.lock = threading.Lock()

    def report(self, action, payload, service_url=None):
        # Rendering uses the CLI's stdout formatter. Serialize sessions within this process.
        with self.lock:
            if action == "audit":
                report = self.run_audit(payload.get("url"))
            elif action == "app-audit":
                report = self.run_audit(service_url, payload)
            elif action == "demo":
                report = self.demo_report()
            else:
                report = payload
                if report.get("format") not in self.formats:
                    raise ValueError("Choose a JSON report saved by Exposure Ledger.")
            html = self.render(report)
            key = secrets.token_urlsafe(12)
            self.reports[key] = (html, json.dumps(report, ensure_ascii=True))
            if len(self.reports) > 5:
                self.reports.popitem(last=False)
            return key


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, kind, extra=()):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        app = self.server
        if self.headers.get("Host") == f"127.0.0.1:{app.server_port}" and self.path.startswith(app.prefix):
            return self.path[len(app.prefix):]
        return None

    def do_GET(self):
        route = self.route()
        if route == "":
            csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
            return self.reply(200, (ROOT / "start_screen.html").read_text(), "text/html",
                              [("Content-Security-Policy", csp)])
        if route == "start.js":
            return self.reply(200, (ROOT / "start.js").read_text(), "text/javascript")
        if route and "/" in route:
            key, name = route.split("/", 1)
            saved = self.server.reports.get(key)
            if saved and name in ("", "download.html", "download.json"):
                html, snapshot = saved
                if not name:
                    return self.reply(200, html.replace("<!-- launcher navigation -->", BAR, 1), "text/html")
                kind, body = ("application/json", snapshot) if name.endswith("json") else ("text/html", html)
                return self.reply(200, body, kind, [("Content-Disposition", f'attachment; filename="exposure-report.{name.split(".")[-1]}"')])
            if name == "":
                return self.reply(404, '<p>This report has expired. <a href="../">Return to the start screen</a>.</p>', "text/html")
        self.reply(404, "Page unavailable.", "text/plain")

    def do_POST(self):
        action = self.route()
        if action not in ("audit", "app-audit", "import", "demo", "quit") or self.headers.get("Origin") != self.server.origin:
            return self.reply(403, '{"error":"Reopen the local start screen."}', "application/json")
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, '{"error":"Expected JSON."}', "application/json")
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= length <= MAX_BODY:
                return self.reply(413, '{"error":"Choose a file of 16 MiB or less."}', "application/json")
            body = self.rfile.read(length)
            if action == "app-audit":
                url = unquote(self.headers.get("X-Ledger-Service", ""))
                key = self.server.report(action, body, url)
                return self.reply(200, json.dumps({"page": key + "/"}), "application/json")
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("Choose an Exposure Ledger JSON report.")
            if action == "quit":
                self.reply(200, "{}", "application/json")
                self.server.shutdown()
                return
            key = self.server.report(action, payload)
            self.reply(200, json.dumps({"page": key + "/"}), "application/json")
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OSError) as err:
            message = "This JSON file is not a readable Ledger report." if action == "import" else str(err)
            self.reply(400, json.dumps({"error": message}), "application/json")


def serve(app, open_browser=True):
    with app:
        url = app.origin + app.prefix
        print(f"Open Exposure Ledger at {url}\nChoose Quit in the start screen or press Ctrl+C to stop.", flush=True)
        if open_browser:
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        try:
            app.serve_forever()
        except KeyboardInterrupt:
            pass
