import http.client
import hashlib
import json
import threading
import unittest
from unittest.mock import Mock, patch

import launcher
import ledger


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.audit = Mock(wraps=ledger.browser_audit)
        self.app = launcher.LocalApp(self.audit, ledger.offline_demo, ledger.browser_report, ledger.REPORT_FORMATS)
        self.thread = threading.Thread(target=self.app.serve_forever, kwargs={"poll_interval": .01})
        self.thread.start()

    def tearDown(self):
        self.app.shutdown()
        self.thread.join()
        self.app.server_close()

    def request(self, method, route="", payload=None, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.server_port, timeout=3)
        try:
            body = payload if payload is None or isinstance(payload, bytes) else json.dumps(payload)
            conn.request(method, self.app.prefix + route, body=body,
                         headers={"Content-Type": "application/json", "Origin": self.app.origin, **headers})
            with conn.getresponse() as r:
                return r.status, r.read().decode(), dict(r.getheaders())
        finally:
            conn.close()

    def test_demo_download_import_and_back(self):
        status, start, _ = self.request("GET")
        self.assertEqual(status, 200)
        self.assertIn("Run check", start)
        _, body, _ = self.request("POST", "demo", {})
        page = json.loads(body)["page"]
        status, html, _ = self.request("GET", page)
        self.assertEqual(status, 200)
        self.assertIn("Start screen", html)
        self.assertIn("Synthetic offline demo", html)
        _, exported, headers = self.request("GET", page + "download.json")
        self.assertIn("attachment", headers["Content-Disposition"])
        status, body, _ = self.request("POST", "import", json.loads(exported))
        self.assertEqual(status, 200)
        _, standalone, _ = self.request("GET", json.loads(body)["page"] + "download.html")
        self.assertNotIn('href="../"', standalone)
        self.assertIn("Exposure report", standalone)
        self.audit.assert_not_called()

    def test_request_boundaries_and_errors(self):
        for headers in ({"Origin": "https://example.invalid"}, {"Host": "example.invalid"}):
            self.assertEqual(self.request("POST", "audit", {"url":"example.invalid"}, **headers)[0], 403)
        self.audit.assert_not_called()
        self.assertEqual(self.request("POST", "audit", {"url":"ftp://invalid"})[0], 400)
        self.assertEqual(self.request("POST", "import", {"format": "unknown"})[0], 400)
        self.assertEqual(self.request("GET", "../ledger.py")[0], 404)

    def test_retention_and_quit(self):
        pages = [json.loads(self.request("POST", "demo", {})[1])["page"] for _ in range(6)]
        self.assertEqual(self.request("GET", pages[0])[0], 404)
        self.assertEqual(self.request("GET", pages[-1])[0], 200)
        self.assertEqual(self.request("POST", "quit", {})[0], 200)
        self.thread.join(2)
        self.assertFalse(self.thread.is_alive())

    def test_deployed_app_upload_and_fix_plan(self):
        folder = launcher.ROOT / "examples"
        raw = (folder / "demo.cdx.json").read_bytes()
        url = self.app.origin + "/"
        headers = {"X-Ledger-Service": url}
        with patch.object(ledger, "refresh", return_value=ledger.read(folder / "demo-evidence.json")) as refresh:
            status, body, _ = self.request("POST", "app-audit", raw, **headers)
        self.assertEqual(status, 200, body)
        refresh.assert_called_once()
        page = json.loads(body)["page"]
        self.assertIn("Fix plan", self.request("GET", page)[1])
        snapshot = json.loads(self.request("GET", page + "download.json")[1])
        self.assertEqual(snapshot["services"][url]["sbom_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(snapshot["fix_plan"][0]["target"], "1.0.1")
        self.assertEqual(snapshot["endpoints"][url]["url"], url)

        with patch.object(ledger, "refresh", side_effect=OSError("fixture offline")):
            status, body, _ = self.request("POST", "app-audit", raw, **headers)
        self.assertEqual(status, 200, body)
        partial = self.request("GET", json.loads(body)["page"])[1]
        self.assertIn("fixture offline", partial)
        self.assertIn("Incomplete</strong><span>Dependency lookup", partial)

    def test_invalid_upload_stops_before_lookups(self):
        with patch.object(ledger, "refresh") as refresh, patch("endpoint.observe") as observe:
            for raw in (b"{", b"[]", b'{"bomFormat":"SPDX"}'):
                status, body, _ = self.request("POST", "app-audit", raw, **{"X-Ledger-Service": self.app.origin})
                self.assertEqual(status, 400)
                self.assertIn("CycloneDX", body)
            refresh.assert_not_called()
            observe.assert_not_called()
