import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import ledger
import packages
import sarif
import scoring
from test_v2 import HIGH_VECTOR, LODASH, Workspace, comp, evidence, record

TRIVY_SRC = "aquasecurity:trivy:SrcName"


class RpmVersionTests(unittest.TestCase):
    def test_rpmvercmp(self):
        cases = [("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0.1", "2.0.1a", -1), ("5.5p1", "5.5p2", -1),
                 ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1), ("xyz10", "xyz10.1", -1), ("1.0a", "1.0.1", -1),
                 ("6.0.rc1", "6.0", 1), ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1), ("1.0^", "1.0", 1),
                 ("1.0^git1", "1.0", 1), ("1.0^git1", "1.01", -1), ("1.0~rc1^git1", "1.0~rc1", 1), ("010", "10", 0),
                 ("1_0", "1.0", 0)]
        for a, b, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(scoring.compare(a, b, "rpm"), expected)
                self.assertEqual(scoring.compare(b, a, "rpm"), -expected)

    def test_epoch_version_release(self):
        cases = [("1:3.0.7-24.el9", "1:3.0.7-28.el9_4", -1), ("3.5.9-1.el9_9", "1:3.0.7-28.el9_4", -1),
                 ("0:2.34-100.el9_4.2", "2.34-100.el9_4.2", 0), ("2.34-290.el9_9", "2.34-60.el9", 1),
                 ("2.34-83.el9_3.12", "2.34-83.el9_3.7", 1), ("3.0.7", "3.0.7-28.el9", 0)]
        for a, b, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(scoring.compare(a, b, "rpm"), expected)

    def test_fix_boundary(self):
        affected = [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-28.el9_4"}]}]}]
        self.assertEqual(scoring.fixed_version(affected, "1:3.0.7-24.el9", "rpm"), "1:3.0.7-28.el9_4")
        self.assertIsNone(scoring.fixed_version(affected, "1:3.5.1-7.el9_7", "rpm"))


class DistributionTests(unittest.TestCase):
    def test_rocky_and_alma_keep_binary_rpm_names(self):
        rocky = comp("r", "pkg:rpm/rocky/openssl-libs@3.5.9-1.el9_9?arch=x86_64&distro=rocky-9.9&epoch=1",
                     properties=[{"name": TRIVY_SRC, "value": "openssl"}])
        key = packages.key_for(rocky)[0]
        self.assertEqual(key, "pkg:rpm/rocky/openssl-libs@1:3.5.9-1.el9_9?distro=rocky-9")
        self.assertEqual(packages.osv_query(key), {"package": {"name": "openssl-libs", "ecosystem": "Rocky Linux:9"},
                                                   "version": "1:3.5.9-1.el9_9"})
        self.assertEqual(packages.version_scheme(key), "rpm")
        trivy = packages.key_for(comp("a", "pkg:rpm/alma/glibc@2.34-83.el9_3.12?arch=x86_64&distro=alma-9.3"))[0]
        syft = packages.key_for(comp("a", "pkg:rpm/almalinux/glibc@2.34-83.el9_3.12?arch=x86_64&distro=almalinux-9.3"
                                          "&upstream=glibc-2.34-83.el9_3.12.src.rpm"))[0]
        self.assertEqual(trivy, syft)
        self.assertEqual(packages.ecosystem(trivy), "AlmaLinux:9")
        self.assertIn("product stream", packages.key_for(comp("h", "pkg:rpm/redhat/bash@5.1-6.el9?distro=redhat-9.4"))[1])
        self.assertIn("not covered", packages.key_for(comp("z", "pkg:rpm/amazon/bash@5.2?distro=amazon-2023"))[1])
        self.assertEqual(packages.key_for(comp("n", "pkg:rpm/rocky/bash@5.1-6.el9"))[1],
                         "no distribution release in package URL")

    def test_wolfi_subpackages(self):
        def wolfi(name, origin):
            return comp(name, f"pkg:apk/wolfi/{name}@4.0.3-r8?arch=x86_64&distro=20230201",
                        properties=[{"name": TRIVY_SRC, "value": origin},
                                    {"name": "aquasecurity:trivy:SrcVersion", "value": "4.0.3-r8"}])
        sub = packages.key_for(wolfi("openssl-4.0-libssl", "openssl-4.0"))[0]
        origin = packages.key_for(wolfi("openssl-4.0", "openssl-4.0"))[0]
        self.assertEqual(origin, "pkg:apk/wolfi/openssl-4.0@4.0.3-r8")
        self.assertEqual(sub, origin + "?installed=subpackages")
        self.assertEqual(packages.ecosystem(sub), "Wolfi")
        self.assertEqual(packages.base(sub), packages.base(origin))
        only_origin = {"affected": [{"package": {"name": "openssl-4.0", "ecosystem": "Wolfi"},
                                     "database_specific": {"chainguard": {"applies_to_subpackages": False}}}]}
        everywhere = {"affected": [{"package": {"name": "openssl-4.0", "ecosystem": "Wolfi"}}]}
        self.assertFalse(packages.applies(only_origin, sub))
        self.assertTrue(packages.applies(only_origin, origin))
        self.assertTrue(packages.applies(everywhere, sub))
        raw = json.dumps({"bomFormat": "CycloneDX", "components": [wolfi("openssl-4.0-libssl", "openssl-4.0"),
                                                                    wolfi("openssl-4.0", "openssl-4.0")]}).encode()
        self.assertEqual(ledger.read_bom(raw)["packages"], [origin])  # the origin covers its subpackages
        raw = json.dumps({"bomFormat": "CycloneDX", "components": [wolfi("openssl-4.0-libssl", "openssl-4.0")]}).encode()
        self.assertEqual(ledger.read_bom(raw)["packages"], [sub])

    def test_vendor_rating_from_advisory_title(self):
        key = "pkg:rpm/rocky/openssl@1:3.0.7-24.el9?distro=rocky-9"
        vuln = {"id": "RLSA-2024:6783", "summary": "Important: openssl security update", "upstream": ["CVE-2024-6119"],
                "affected": [{"package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                                          {"fixed": "1:3.0.7-28.el9_4"}]}]}]}
        trimmed = ledger.trim(vuln, key)
        self.assertEqual(trimmed["database_severity"], "important")
        self.assertEqual(scoring.severity(trimmed)[0], "high")
        self.assertEqual(trimmed["fixed"], "1:3.0.7-28.el9_4")
        self.assertEqual(scoring.cves(trimmed), {"CVE-2024-6119"})
        self.assertNotIn("database_severity", ledger.trim(dict(vuln, summary="Important: x"), LODASH))


class SarifTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        accepted = [{"service": "worker", "id": "GHSA-bbbb", "reason": "never parses input", "by": "me",
                     "expires": "2099-01-01"}]
        self.ws = Workspace(self.tmp.name, [{"name": "web", "owner": "me", "exposure": "public"},
                                            {"name": "worker", "owner": "me", "exposure": "private"}],
                            [comp("l", LODASH)], accepted=accepted)
        self.ev = evidence({LODASH: [record("GHSA-aaaa", fixed="4.17.21", vector=HIGH_VECTOR, summary="Prototype"),
                                     record("GHSA-bbbb", fixed="4.17.21", label="low")]})

    def document(self, ev=None):
        report, _ = ledger.run(inventory_path=self.ws.inventory, evidence=ev or self.ev, endpoints=False)
        return report, sarif.document(report, self.ws.inventory)

    def test_results_rules_levels_and_locations(self):
        report, doc = self.document()
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(set(rules), {"GHSA-aaaa", "GHSA-bbbb"})
        self.assertEqual(rules["GHSA-aaaa"]["properties"]["security-severity"], "8.0")  # high on the public service
        by = {(r["ruleId"], r["properties"]["service"]): r for r in run["results"]}
        self.assertEqual(len(by), 4)
        self.assertEqual(by["GHSA-aaaa", "web"]["level"], "error")
        self.assertIn("Fix: upgrade to 4.17.21", by["GHSA-aaaa", "web"]["message"]["text"])
        self.assertIn("never parses input", by["GHSA-bbbb", "worker"]["suppressions"][0]["justification"])
        self.assertNotIn("suppressions", by["GHSA-bbbb", "web"])
        lines = self.ws.inventory.read_text().splitlines()
        for (_, service), result in by.items():
            place = result["locations"][0]["physicalLocation"]
            self.assertEqual(Path(place["artifactLocation"]["uri"]).name, "inventory.json")
            self.assertIn(f'"name": "{service}"', lines[place["region"]["startLine"] - 1])

    def test_fingerprint_survives_an_upgrade_that_is_still_affected(self):
        _, before = self.document()
        newer = LODASH.replace("4.17.20", "4.17.21")
        ws_bom = json.loads((self.ws.folder / "app.cdx.json").read_text())
        ws_bom["components"][0]["purl"] = newer
        ledger.save(self.ws.folder / "app.cdx.json", ws_bom)
        _, after = self.document(evidence({newer: [record("GHSA-aaaa", vector=HIGH_VECTOR)]}))

        def prints(doc):
            return {(r["ruleId"], r["properties"]["service"]): r["partialFingerprints"][sarif.FINGERPRINT]
                    for r in doc["runs"][0]["results"]}
        self.assertEqual(prints(before)["GHSA-aaaa", "web"], prints(after)["GHSA-aaaa", "web"])

    def test_checks_and_gaps(self):
        report = {"generated": ledger.now().isoformat(), "source": "Surface only", "gaps": ["feed partly down"],
                  "services": {}, "findings": [],
                  "endpoints": {"web": {"checks": {
                      "hsts": {"state": "fail", "detail": "No HSTS header", "priority": "review", "action": "Add it"},
                      "certificate": {"state": "unknown", "detail": "No verified observation", "priority": "high"},
                      "https": {"state": "pass", "detail": "ok", "priority": None}}}},
                  "surface": {"gaps": [], "findings": [{"state": "fail", "detail": "Shodan reported port 6379",
                                                        "priority": "urgent", "action": "Close it", "id": "port/6379",
                                                        "target": "45.33.20.10", "kind": "unexpected port"}]}}
        run = sarif.document(report, self.ws.inventory)["runs"][0]
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        self.assertEqual(levels, {"endpoint/hsts": "warning", "endpoint/certificate": "warning",
                                  "surface/port/6379": "error"})
        notes = run["invocations"][0]["toolExecutionNotifications"]
        self.assertEqual([n["message"]["text"] for n in notes], ["Coverage gap: feed partly down"])

    def test_cli_writes_sarif_and_protects_inputs(self):
        ev_path = self.ws.folder / "ev.json"
        ledger.save(ev_path, self.ev)
        out = self.ws.folder / "out.sarif"
        argv = ["ledger", "report", str(self.ws.inventory), "--evidence", str(ev_path), "--sarif", str(out)]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            ledger.main()
        self.assertEqual(len(json.loads(out.read_text())["runs"][0]["results"]), 4)
        argv[-1] = str(ev_path)
        with patch.object(sys, "argv", argv), self.assertRaises(ValueError):
            ledger.main()

    def test_relative_uri_from_the_working_directory(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.ws.folder.parent)
        _, doc = self.document()
        uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, f"{self.ws.folder.name}/inventory.json")


if __name__ == "__main__":
    unittest.main()
