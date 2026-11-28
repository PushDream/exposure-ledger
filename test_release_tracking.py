import contextlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import deployment
import ledger
import notify
import sbomgen
from benchmarks.patch_decisions import benchmark, snapshot


class ReleaseTrackingTests(unittest.TestCase):
    def test_patch_decision_benchmark(self):
        with contextlib.redirect_stdout(io.StringIO()):
            metrics = benchmark()
        self.assertEqual(metrics["passed"], metrics["cases"], metrics)

    def test_hash_and_runtime_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            baseline = snapshot(folder, "1.0.0")
            path = folder / "inventory.json"
            for filename, key, value in (("runtime.json", "environment", "staging"),
                                         ("runtime.json", "service", "wrong"),
                                         ("build.json", "sbom_sha256", "0"*64)):
                evidence = path.parent / filename
                original = ledger.read(evidence)
                ledger.save(evidence, dict(original, **{key: value}))
                asset = ledger.inventory(path)["web"]
                self.assertEqual(asset["deployment"]["state"], "unverified")
                self.assertEqual(ledger.gate(dict(baseline, services={"web": asset}), "high"), 3)
                ledger.save(evidence, original)
            self.assertEqual(ledger.inventory(path)["web"]["deployment"]["state"], "matched")

    def test_pending_evidence_survives_repeats_and_recovers(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            r = snapshot(folder, "1.0.0")
            r = snapshot(folder, "2.0.0", r, fault="missing lookup")
            self.assertEqual(len(r["pending_findings"]), 2)
            r = snapshot(folder, "2.0.0", r, fault="missing lookup")
            self.assertEqual(r["changes"], [])
            self.assertEqual(ledger.gate(r, "high"), 3)
            self.assertEqual(len(r["pending_findings"]), 2)
            r = snapshot(folder, "2.0.0", r)
            self.assertEqual([e["status"] for e in r["changes"]], ["still affected after version change"]*2)
            msg, _ = notify.compose(r, False, "high", set())
            self.assertEqual(msg.count("STILL AFFECTED"), 2)
            self.assertEqual(r["pending_findings"], [])

    def test_parallel_versions_aliases_and_distro_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            old = snapshot(Path(folder), "1.0.0")
            new = snapshot(Path(folder), "2.0.0")
            old["findings"] = [dict(old["findings"][0], ids=["TEST-A"], advisory="TEST-A")]
            new["findings"] = [dict(old["findings"][0], package="pkg:npm/demo@2.0.0", advisory="CVE-TEST",
                                    ids=["TEST-A", "CVE-TEST"]), old["findings"][0]]
            rows = ledger.changes(old, new)
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(rows[0]["current_packages"]), 2)
            self.assertEqual(rows[0]["status"], "still affected after version change")
            for report, distro in ((old, "11"), (new, "12")):
                report["findings"] = [dict(report["findings"][0], package=f"pkg:deb/debian/demo@1?distro=debian-{distro}")]
            self.assertEqual(len(ledger.changes(old, new)), 2)

    def test_failed_capture_and_bound_sbom_preservation(self):
        for output in ("false sha256:" + "0"*64, "true latest"):
            proc = subprocess.CompletedProcess([], 0, stdout=output, stderr="")
            with patch.object(subprocess, "run", return_value=proc), self.assertRaises(ValueError):
                deployment.capture("app", "production", "fixture")
        with patch.object(sbomgen, "pick") as pick:
            self.assertEqual(sbomgen.generate_all("inventory.json", {"services": [
                {"image": "test", "deployment": {"environment": "production"}}]}, preserve_bound=True), {})
        pick.assert_not_called()


if __name__ == "__main__":
    unittest.main()
