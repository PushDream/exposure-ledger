import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ledger

EXAMPLES = Path(__file__).parent / "examples"
PKG = "pkg:npm/demo-renderer@1.0.0"


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.assets = ledger.inventory(EXAMPLES / "inventory.json")
        self.evidence = ledger.read(EXAMPLES / "demo-evidence.json")

    def test_priority_and_provenance(self):
        result = ledger.analyze(self.assets, self.evidence)
        public, private = result["findings"]
        self.assertEqual((public["priority"], private["priority"]), ("urgent", "high"))
        self.assertEqual(public["dependency_path"], ["demo-app", PKG])
        self.assertEqual(public["kev"], ["DEMO-CVE-1"])

    def test_missing_evidence_does_not_clear_findings(self):
        previous = ledger.analyze(copy.deepcopy(self.assets), self.evidence)
        self.evidence["packages"].clear()
        current = ledger.analyze(self.assets, self.evidence)
        delta = ledger.changes(previous, current)
        self.assertEqual([row["status"] for row in delta], ["coverage uncertain"] * 2)

    def test_cycle_and_shortest_path(self):
        bom = {"metadata": {"component": {"bom-ref": "a"}}, "dependencies": [
            {"ref": "a", "dependsOn": ["b", "c"]}, {"ref": "b", "dependsOn": ["c"]},
            {"ref": "c", "dependsOn": ["a"]}]}
        self.assertEqual(ledger.dependency_paths(bom, {"c": PKG})[PKG], ["a", PKG])

    def test_pagination_and_withdrawals(self):
        pages = [{"next_page_token": "next"}, {"vulns": [
            {"id": "withdrawn", "withdrawn": "2024-01-01"}, {"id": "live"}]}]
        with patch.object(ledger, "fetch", side_effect=pages) as mock:
            self.assertEqual([v["id"] for v in ledger.lookup(PKG)], ["live"])
            self.assertEqual(mock.call_args.args[1]["page_token"], "next")

    def test_stale_and_missing_time(self):
        for value in [None, "2000-01-01T00:00:00Z"]:
            self.assertTrue(ledger.age_warning(value, 7, "SBOM"))

    def test_atomic_output(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "evidence.json"
            ledger.save(path, self.evidence)
            with self.assertRaises(TypeError):
                ledger.save(path, {"invalid": object()})
            self.assertEqual(ledger.read(path), self.evidence)


if __name__ == "__main__":
    unittest.main()
