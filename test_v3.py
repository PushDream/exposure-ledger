import datetime as dt
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import acceptance
import ledger
import notify
import scoring
import surface
import timeline
from test_v2 import HIGH_VECTOR, LODASH, Workspace, comp, evidence, record

EVIL = "pkg:npm/flatmap-stream@0.1.1"


def ago(days):
    return (ledger.now() - dt.timedelta(days=days)).isoformat()


class MaliciousTests(unittest.TestCase):
    def test_detection(self):
        self.assertTrue(ledger.is_malicious({"id": "MAL-2025-20690"}))
        self.assertTrue(ledger.is_malicious({"id": "GHSA-9x64-5r7x-2q53", "database_specific": {"cwe_ids": ["CWE-506"]}}))
        self.assertTrue(ledger.is_malicious({"id": "GHSA-x", "aliases": ["MAL-2024-1"]}))
        self.assertFalse(ledger.is_malicious({"id": "GHSA-y", "database_specific": {"cwe_ids": ["CWE-79"]}}))
        trimmed = ledger.trim({"id": "MAL-2025-1", "affected": [{"package": {"name": "flatmap-stream", "ecosystem": "npm"},
                                                                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}, EVIL)
        self.assertTrue(trimmed["malicious"])

    def test_one_urgent_removal_even_when_private(self):
        with tempfile.TemporaryDirectory() as folder:
            ws = Workspace(folder, [{"name": "worker", "owner": "me", "exposure": "private"}],
                           [comp("e", EVIL), comp("l", LODASH)],
                           accepted=[{"service": "worker", "id": "MAL-2025-1", "reason": "test", "by": "me",
                                      "expires": "2099-01-01"}])
            ev = evidence({EVIL: [dict(record("MAL-2025-1"), malicious=True),
                                  dict(record("GHSA-9x64-5r7x-2q53"), malicious=True)],
                           LODASH: [record("GHSA-aaaa", fixed="4.17.21", vector=HIGH_VECTOR)]})
            report, _ = ledger.run(inventory_path=ws.inventory, evidence=ev, endpoints=False)
        bad = [f for f in report["findings"] if f["malicious"]]
        self.assertEqual(len(bad), 1)  # MAL and GitHub malware advisories are one compromise
        self.assertEqual((bad[0]["priority"], bad[0]["reason"]), ("urgent", scoring.MALICIOUS_REASON))
        self.assertEqual(sorted(bad[0]["ids"]), ["GHSA-9x64-5r7x-2q53", "MAL-2025-1"])
        self.assertEqual(bad[0]["acceptance_void"], "malicious package")  # the acceptance does not hide it
        self.assertTrue(report["fix_plan"][0]["remove"])
        self.assertEqual(report["fix_plan"][0]["package"], EVIL)
        self.assertIn("MALICIOUS PACKAGE worker", notify.finding_line("NEW URGENT", bad[0]))

    def test_explicit_override(self):
        entry = {"service": "w", "id": "MAL-1", "reason": "research fixture", "by": "me", "expires": "2099-01-01",
                 "status": "accepted", "covers_malicious": True}
        finding = dict(service="w", package=EVIL, advisory="MAL-1", ids=["MAL-1"], priority="urgent", malicious=True)
        report = acceptance.apply({"gaps": [], "findings": [finding]}, [entry])
        self.assertEqual(len(report["accepted"]), 1)
        with self.assertRaises(ValueError):
            acceptance.load("x.json", {"accepted": [dict(entry, covers_malicious="yes")]})


ZONE = "example.com"
CRT = "https://crt.sh/?q=%25.example.com&output=json&deduplicate=Y"
SPOT = "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names"


def doh(name, *addresses, missing=False):
    base = f"https://cloudflare-dns.com/dns-query?name={name}&type="
    if missing:
        return {base + "A": {"Status": 3}, base + "AAAA": {"Status": 3}}
    return {base + "A": {"Status": 0, "Answer": [{"type": 1, "data": a} for a in addresses]}, base + "AAAA": {"Status": 0}}


def exact(answers):
    def fetch(url, payload=None, headers=None):
        if url not in answers:
            raise AssertionError(f"unexpected request {url}")
        value = answers[url]
        if isinstance(value, int):
            raise HTTPError(url, value, "error", None, None)
        return value
    return fetch


def answers(crt=None):
    data = {CRT: crt if crt is not None else [
                {"name_value": "www.example.com\n*.example.com\ndev.example.com\nold.example.com\nother.org",
                 "not_before": "2025-01-01T00:00:00", "not_after": "2099-01-01T00:00:00"}],
            SPOT: [{"id": "7", "dns_names": ["api.example.com"], "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2099-01-01T00:00:00Z"}],
            SPOT + "&after=7": [],
            "https://internetdb.shodan.io/45.33.20.10": {"ports": [80, 443], "tags": [], "hostnames": []},
            "https://internetdb.shodan.io/45.33.20.20": {"ports": [22, 6379, 8443], "tags": [], "hostnames": []},
            "https://internetdb.shodan.io/45.33.20.30": {"ports": [22, 3306], "tags": ["cdn"], "hostnames": []},
            "https://internetdb.shodan.io/52.4.20.7": 404}
    for name, addresses in [("example.com", ["45.33.20.10"]), ("www.example.com", ["45.33.20.10"]),
                            ("dev.example.com", ["45.33.20.20"]), ("api.example.com", ["10.0.0.5"]),
                            ("cdn.example.com", ["45.33.20.30"])]:
        data.update(doh(name, *addresses))
    data.update(doh("old.example.com", missing=True))
    return data


def trace(url):
    return "fl=1\nip=52.4.20.7\nts=1\n"


class SurfaceTests(unittest.TestCase):
    def collect(self, data=None, services=None, addresses=("auto",)):
        return surface.collect([ZONE], list(addresses), services or [{"name": "site", "url": "https://www.example.com/"}],
                               exact(data or answers()), trace)

    def test_findings(self):
        section = self.collect()
        found = {(f["target"], f["id"]): f["priority"] for f in section["findings"]}
        self.assertEqual(found, {("45.33.20.20", "port/6379"): "urgent", ("45.33.20.20", "port/22"): "high",
                                 ("45.33.20.20", "port/8443"): "review", ("dev.example.com", "untracked"): "review",
                                 ("example.com", "untracked"): "review", ("api.example.com", "untracked"): "low"})
        status = {h["host"]: h["status"] for h in section["hosts"]}
        self.assertEqual(status["www.example.com"], "tracked")
        self.assertEqual(status["old.example.com"], "historical")
        self.assertNotIn("other.org", status)
        self.assertTrue(any(h["wildcard"] for h in section["hosts"] if h["host"] == "example.com"))
        mine = next(a for a in section["addresses"] if a["address"] == "52.4.20.7")
        self.assertEqual((mine["note"], mine["hosts"]), ("no data", ["(this machine's public address)"]))
        self.assertEqual(section["gaps"], [])

    def test_shared_addresses_raise_no_port_findings(self):
        data = answers(crt=[{"name_value": "cdn.example.com", "not_before": "2026-01-01", "not_after": "2099-01-01"}])
        section = self.collect(data, services=[{"name": "c", "url": "https://cdn.example.com/"}], addresses=())
        self.assertFalse([f for f in section["findings"] if f["target"] == "45.33.20.30"])
        self.assertEqual(next(a for a in section["addresses"] if a["address"] == "45.33.20.30")["shared"],
                         "Shodan tags it cdn")

    def test_certificate_log_fallback_and_outage(self):
        data = answers()
        data[CRT] = 502
        section = self.collect(data)
        self.assertEqual(section["sources"][ZONE], ["Cert Spotter"])
        self.assertIn("api.example.com", {h["host"] for h in section["hosts"]})
        data[SPOT] = 500
        section = self.collect(data)
        self.assertIn("Certificate logs unavailable", section["gaps"][0])

    def test_acceptance_gate_and_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            ws = Workspace(folder, [{"name": "site", "owner": "me", "exposure": "public",
                                     "url": "https://www.example.com/"}], [comp("l", LODASH)],
                           accepted=[{"service": "*", "id": "port/22", "reason": "SSH with keys only", "by": "me",
                                      "expires": "2099-01-01"}])
            data = ledger.read(ws.inventory)
            settings = ledger.surface_settings(data, [ZONE], ["auto"])
            with patch.object(ledger, "fetch", exact(answers())), patch.object(ledger, "fetch_text", trace):
                first = ledger.surface_run(ws.inventory, data, settings)
                changed = answers()
                changed["https://internetdb.shodan.io/45.33.20.20"] = {"ports": [22, 6379, 8443, 3389]}
                with patch.object(ledger, "fetch", exact(changed)):
                    second = ledger.surface_run(ws.inventory, data, settings, first)
        ssh = next(f for f in first["surface"]["findings"] if f["id"] == "port/22")
        self.assertEqual(ssh["accepted"]["reason"], "SSH with keys only")
        self.assertEqual(ledger.blocking(first), {"urgent", "review", "low"})
        self.assertEqual(ledger.gate(first, "urgent"), 3)
        self.assertEqual(second["surface_changes"],
                         [{"kind": "port", "target": "45.33.20.20", "port": 3389, "change": "newly reported open"}])
        self.assertIn("SURFACE port 3389 newly reported open on 45.33.20.20",
                      notify.compose(second, False, "high", set())[0])
        self.assertFalse([n for n in first["notices"] if "matches nothing" in n["text"]])

    def test_incomplete_surface_blocks_a_strict_gate(self):
        data = answers()
        data[CRT], data[SPOT] = 502, 502
        report = {"gaps": [], "services": {}, "findings": [], "surface": self.collect(data)}
        with patch("sys.stderr"):
            self.assertEqual(ledger.gate(report, None, require_complete=True), 4)

    def test_settings(self):
        self.assertEqual(ledger.surface_settings({"surface": {"zones": ["b.com"]}}, ["a.com"], [])["zones"],
                         ["a.com", "b.com"])
        for bad in [{}, {"surface": {"zones": ["a.com"], "max_names": 0}}, {"surface": []}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ledger.surface_settings(bad)
        with self.assertRaises(ValueError):
            surface.collect([], ["10.0.0.1"], [], exact({}), trace)


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Workspace(self.tmp.name, [{"name": "web", "owner": "me", "exposure": "public"}], [comp("l", LODASH)])

    def run_report(self, ev, baseline=None):
        return ledger.run(inventory_path=self.ws.inventory, evidence=ev, endpoints=False, baseline=baseline)[0]

    def upgrade(self, version):
        ledger.save(self.ws.folder / "app.cdx.json", ledger.read(self.ws.folder / "app.cdx.json") | {
            "components": [comp("l", f"pkg:npm/lodash@{version}")]})

    def test_age_survives_an_upgrade_that_is_still_affected(self):
        first = self.run_report(evidence({LODASH: [record("GHSA-aaaa", fixed="4.17.30", vector=HIGH_VECTOR)]}))
        for f in first["findings"]:
            f["first_seen"] = f["priority_since"] = ago(40)
        self.upgrade("4.17.21")
        newer = "pkg:npm/lodash@4.17.21"
        second = self.run_report(evidence({newer: [record("GHSA-aaaa", fixed="4.17.30", vector=HIGH_VECTOR)]}), first)
        finding = second["findings"][0]
        self.assertEqual(finding["first_seen"], first["findings"][0]["first_seen"])
        self.assertEqual((finding["priority"], finding["overdue_days"]), ("high", 10))  # 30-day deadline
        self.assertIn("past its 30-day high deadline", second["notices"][0]["text"])
        self.assertEqual(second["metrics"]["overdue"], {"high": 1})
        self.assertEqual(second["metrics"]["oldest_open_days"], {"high": 40})

    def test_priority_change_restarts_the_deadline(self):
        first = self.run_report(evidence({LODASH: [record("GHSA-aaaa", ["CVE-2024-1"], vector=HIGH_VECTOR)]}))
        for f in first["findings"]:
            f["first_seen"] = f["priority_since"] = ago(20)
        second = self.run_report(evidence({LODASH: [record("GHSA-aaaa", ["CVE-2024-1"], vector=HIGH_VECTOR)]},
                                          kev={"CVE-2024-1": {"action": "Patch."}}), first)
        finding = second["findings"][0]
        self.assertEqual(finding["priority"], "urgent")
        self.assertEqual(finding["first_seen"], first["findings"][0]["first_seen"])
        self.assertEqual(finding["priority_since"], second["generated"])
        self.assertNotIn("overdue_days", finding)

    def test_fix_is_recorded_with_days_open(self):
        first = self.run_report(evidence({LODASH: [record("GHSA-aaaa", fixed="4.17.21", vector=HIGH_VECTOR)]}))
        for f in first["findings"]:
            f["first_seen"] = f["priority_since"] = ago(12)
        self.upgrade("4.17.21")
        second = self.run_report(evidence({"pkg:npm/lodash@4.17.21": []}), first)
        fixed = second["metrics"]["fixed_this_run"]
        self.assertEqual([(r["advisory"], r["days_open"]) for r in fixed], [("GHSA-aaaa", 12)])
        self.assertIn("(open 12 day(s))", notify.change_line(second["changes"][0]))
        ledger_file = self.ws.folder / "fixes.jsonl"
        stats = timeline.record_fixes(ledger_file, second)
        self.assertEqual(stats, {"high": {"fixed": 1, "median_days": 12}})
        self.assertEqual(timeline.record_fixes(ledger_file, dict(second, metrics={"fixed_this_run": []})), stats)

    def test_check_since_and_policy(self):
        previous = {"generated": ago(5), "endpoints": {"s": {"checks": {"hsts": {"state": "fail", "priority": "review",
                                                                                 "since": ago(100)}}}}}
        current = {"generated": ledger.now().isoformat(), "endpoints": {"s": {"checks": {
            "hsts": {"state": "fail", "priority": "review"}, "https": {"state": "pass", "priority": None}}}}}
        timeline.check_since(previous, current)
        self.assertEqual(current["endpoints"]["s"]["checks"]["hsts"]["since"],
                         previous["endpoints"]["s"]["checks"]["hsts"]["since"])
        timeline.deadlines(current, timeline.policy({}), ledger.now())
        self.assertEqual(current["endpoints"]["s"]["checks"]["hsts"]["overdue_days"], 10)
        self.assertEqual(current["notices"], [])  # review items are reported, not alerted
        self.assertEqual(timeline.policy({"deadlines": {"urgent": 2}})["urgent"], 2)
        for bad in [{"deadlines": {"urgent": -1}}, {"deadlines": {"soon": 3}}, {"deadlines": {"high": True}}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                timeline.policy(bad)


if __name__ == "__main__":
    unittest.main()
