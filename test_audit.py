import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch
import io
import ledger
import unittest

import dns_inventory
import endpoint
from ledger import read, save

ROOT = Path(__file__).resolve().parent


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(405 if self.path == "/fallback" else 503 if self.path == "/down" else 302)
        self.send_header("Location", "/unexpected")
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.end_headers()

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def server(tls=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
        if tls:
            httpd.socket = tls.wrap_socket(httpd.socket, server_side=True)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield httpd.server_port
        finally:
            httpd.shutdown()
            thread.join()


def cli(*args, **kwargs):
    return subprocess.run([sys.executable, str(ROOT / "ledger.py"), *map(str, args)],
                          capture_output=True, text=True, **kwargs)


class EndpointTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(endpoint.endpoint_url("EXAMPLE.test"), "https://example.test/")
        self.assertEqual(endpoint.endpoint_url("http://[::1]:8080"), "http://[::1]:8080/")
        for url in ["ftp://host", "https://user@host", "host/?key", "host:65536",
                    "https://[::1]oops/", "host/#x", "https://host:0", "https://host/\rfoo"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                endpoint.endpoint_url(url)

    def test_http_and_redirect(self):
        with server() as port:
            base = f"http://127.0.0.1:{port}"
            self.assertEqual(endpoint.observe(base + "/")["http_status"], 302)
            fallback = endpoint.observe(base + "/fallback")
            self.assertEqual((fallback["method"], fallback["http_status"]), ("GET", 200))
            self.assertEqual(endpoint.observe(base + "/down")["checks"]["response"]["priority"], "high")

    def test_failed_request_indeterminate(self):
        with server() as port:
            url = f"http://127.0.0.1:{port}/fallback"
            before = endpoint.observe(url)
        after = endpoint.observe(url)
        self.assertEqual(after["checks"]["response"]["state"], "unknown")
        self.assertIn(dict(service="svc", check="response", before="pass", after="unknown"),
                      endpoint.compare({"svc": before}, {"svc": after}))

    def test_report_distinguishes_reset_from_expired_certificate(self):
        url = "https://fixture.test/"
        with patch("endpoint.http.client.HTTPSConnection") as connection:
            connect = connection.return_value.connect
            connect.side_effect = ConnectionResetError(54, "Connection reset by peer")
            report, _ = ledger.run(url=url)
            checks = report["endpoints"][url]["checks"]
            self.assertEqual(checks["certificate"]["state"], "unknown")
            self.assertIn("before certificate verification", checks["response"]["action"])
            html = ledger.browser_report(report)
            self.assertIn(">Inconclusive</span>", html)
            self.assertIn("Not assessed", html)
            self.assertNotIn(">High</span>", html)

            expired = ssl.SSLCertVerificationError()
            expired.verify_message = "certificate has expired"
            connect.side_effect = expired
            report, _ = ledger.run(url=url)
            checks = report["endpoints"][url]["checks"]
            self.assertEqual(checks["certificate"]["state"], "fail")
            self.assertIn("exact expiry date", checks["expiry"]["detail"])
            self.assertIn(">High</span>", ledger.browser_report(report))

    @unittest.skipUnless(shutil.which("openssl"), "test certificate generation requires OpenSSL")
    def test_verified_tls_expiry_and_untrusted_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            cert, key, conf = (folder / name for name in ("cert.pem", "key.pem", "tls.cnf"))
            conf.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\n"
                            "subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n"
                            "keyUsage=critical,keyCertSign,digitalSignature,keyEncipherment\n"
                            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                            "-subj", "/CN=localhost", "-config", str(conf), "-keyout", str(key),
                            "-out", str(cert)], capture_output=True, check=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            with server(ctx) as port:
                url = f"https://127.0.0.1:{port}/fallback"
                self.assertEqual(endpoint.observe(url)["checks"]["certificate"]["state"], "fail")
                report = folder / "report.json"
                result = cli("audit", "--url", url, "--out", report, "--fail-on", "high",
                             env={**os.environ, "SSL_CERT_FILE": str(cert)})
                self.assertEqual(result.returncode, 3, result.stderr)
                checks = read(report)["endpoints"][url]["checks"]
                self.assertEqual([checks[k]["state"] for k in ("certificate", "hsts", "expiry")],
                                 ["pass", "pass", "fail"])

    def test_feed_outage_preserves_endpoint_observations(self):
        with tempfile.TemporaryDirectory() as directory, server() as port:
            folder = Path(directory)
            inv, snap = folder / "inventory", folder / "snapshot"
            save(inv, {"services": [dict(name="local", owner="web", exposure="private",
                         url=f"http://127.0.0.1:{port}/", sbom=str(ROOT / "examples/demo.cdx.json"))]})
            with patch.object(sys, "argv", ["ledger", "audit", "--inventory", str(inv), "--sync",
                                             "--out", str(snap)]), patch.object(
                    ledger, "refresh", side_effect=OSError("feed unavailable")), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ledger.main(), 1)
            report = read(snap)
            self.assertIn("feed unavailable", report["gaps"][0])
            self.assertEqual(report["endpoints"]["local"]["http_status"], 302)

    def test_combined_workflow_and_saved_replay(self):
        with tempfile.TemporaryDirectory() as directory, server() as port:
            folder = Path(directory)
            inv, snap, second = (folder / name for name in ("inv", "snapshot", "second"))
            assets = read(ROOT / "examples/inventory.json")
            for service in assets["services"]:
                service.update(sbom=str(ROOT / "examples/demo.cdx.json"),
                               url=f"http://127.0.0.1:{port}/fallback")
            save(inv, assets)
            cmd = ("audit", "--inventory", inv, "--evidence", ROOT / "examples/demo-evidence.json")
            result = cli(*cmd, "--out", snap, "--fail-on", "urgent")
            self.assertEqual(result.returncode, 3, result.stderr)
            data = read(snap)
            self.assertEqual(len(data["endpoints"]), 2)
            self.assertEqual(len(data["findings"]), 2)
            self.assertEqual(cli("show", snap).returncode, 0)
            self.assertEqual(cli(*cmd, "--previous", snap, "--out", second).returncode, 0)
            self.assertEqual(read(second)["endpoint_changes"], [])
            self.assertNotEqual(cli(*cmd, "--out", inv).returncode, 0)
            self.assertEqual(read(inv), assets)


class DiscoveryTests(unittest.TestCase):
    def test_provider_comparison(self):
        records = read(ROOT / "examples/dns-records.json")
        assets = read(ROOT / "examples/inventory.json")["services"]
        rows = dns_inventory.discover(records, "example.test", assets)["hosts"]
        self.assertEqual([r["status"] for r in rows], ["DNS only", "tracked"])
        cf = {"success": True, "result": [{"name": "*.example.test", "type": "A"},
                                         {"name": "outside.test", "type": "A"}]}
        rows = dns_inventory.discover(cf, "example.test", assets)["hosts"]
        self.assertEqual([r["status"] for r in rows], ["wildcard", "configured only"])

    def test_partial_exports_rejected(self):
        for partial in [{"ResourceRecordSets": [], "IsTruncated": True},
                        {"success": True, "result": [], "result_info": {"total_pages": 2}}]:
            with self.assertRaises(ValueError):
                dns_inventory.discover(partial, "example.test", [])
