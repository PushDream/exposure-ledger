from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import ledger
import onboarding
import report_html

ROOT = Path(__file__).resolve().parent
EXAMPLES = ROOT / "examples"


def cli(*args):
    return subprocess.run([sys.executable, str(ROOT / "ledger.py"), *args], capture_output=True, text=True)


class UsabilityTests(unittest.TestCase):
    def test_demo_and_saved_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            html, snapshot = Path(folder) / "report.html", Path(folder) / "saved.json"
            r = cli("demo", "--html", html)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Synthetic offline demo", html.read_text())
            r = cli("report", EXAMPLES / "inventory.json", "--evidence", EXAMPLES / "demo-evidence.json",
                    "--html", html, "--out", snapshot)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Fix plan", html.read_text())
            original = snapshot.read_bytes()
            self.assertNotEqual(cli("show", snapshot, "--html", snapshot).returncode, 0)
            self.assertEqual(snapshot.read_bytes(), original)
            self.assertEqual(cli("show", snapshot, "--html", html).returncode, 0)
            self.assertNotEqual(cli("report", EXAMPLES / "inventory.json", "--evidence",
                                    EXAMPLES / "demo-evidence.json", "--out", snapshot, "--html", snapshot).returncode, 0)
            self.assertEqual(snapshot.read_bytes(), original)

    def test_untrusted_fields_are_text(self):
        report, _ = ledger.run(inventory_path=EXAMPLES / "inventory.json",
                               evidence=ledger.read(EXAMPLES / "demo-evidence.json"), endpoints=False)
        payload = '<img src=x onerror="boom()">'
        report["findings"][0]["summary"] = payload
        report["gaps"] = [payload]
        page = report_html.render(report, payload)
        self.assertNotIn(payload, page)
        self.assertIn("Evidence is incomplete", page)
        self.assertIn("&lt;img", page)
        self.assertEqual(len(re.findall("<script>", page)), 1)
        import base64
        digest = base64.b64encode(hashlib.sha256(report_html.SCRIPT.encode()).digest()).decode()
        self.assertIn("sha256-" + digest, page)

    def test_setup_retries_validates_and_preserves_files(self):
        with tempfile.TemporaryDirectory() as folder:
            inventory = Path(folder) / "config" / "inventory.json"
            answers = ["ftp://invalid", "localhost", "", "ops", "invalid", "private",
                       str(Path(folder) / "missing"), str(EXAMPLES / "demo.cdx.json")]
            with patch("builtins.input", side_effect=answers), redirect_stdout(io.StringIO()) as output:
                onboarding.initialize(inventory, ledger.read_bom)
            self.assertTrue(ledger.inventory(inventory)["localhost"]["packages"])
            self.assertIn("--sync", output.getvalue())
            original = inventory.read_bytes()
            with self.assertRaisesRegex(ValueError, "already exists"):
                onboarding.initialize(inventory, ledger.read_bom)
            self.assertEqual(inventory.read_bytes(), original)
            other = Path(folder) / "cancelled.json"
            with patch("builtins.input", side_effect=EOFError), redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
                onboarding.initialize(other, ledger.read_bom)
            self.assertFalse(other.exists())
