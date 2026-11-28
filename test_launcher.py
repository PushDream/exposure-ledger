import http.client
import json
import threading
import unittest
from unittest.mock import Mock

import launcher
import ledger


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.audit = Mock(side_effect=lambda url: ledger.run(url=url)[0])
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
            body = None if payload is None else json.dumps(payload)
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
