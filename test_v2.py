import contextlib
import datetime as dt
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import acceptance
import endpoint
import exposure
import ledger
import notify
import packages
import sbomgen
import scoring

TODAY = dt.date(2026, 11, 28)
LODASH = "pkg:npm/lodash@4.17.20"
REQUESTS = "pkg:pypi/requests@2.31.0"


def comp(ref, purl, **extra):
    return {"type": "library", "name": ref, "bom-ref": ref, "purl": purl, **extra}


def bom(components, serial="urn:uuid:11111111-2222-3333-4444-555555555555"):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "serialNumber": serial,
            "metadata": {"timestamp": ledger.now().isoformat(),
                         "component": {"type": "application", "name": "app", "bom-ref": "app"}},
            "components": components,
            "dependencies": [{"ref": "app", "dependsOn": [c["bom-ref"] for c in components if "bom-ref" in c]}]}


def evidence(found, kev=None, epss=None):
    stamp = ledger.now().isoformat()
    return {"format": "exposure-evidence/2", "source": ledger.SOURCE, "fetched": stamp, "kev_published": stamp,
            "kev": kev or {}, "epss": epss or {}, "epss_date": None, "gaps": [], "packages": found}


def record(id_, aliases=(), fixed=None, vector=None, label=None, summary=None):
    rec = {"id": id_, "aliases": list(aliases), "summary": summary or f"summary of {id_}", "fixed": fixed}
    if fixed:
        rec["affected"] = [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]
    if vector:
        rec["severity"] = [{"type": "CVSS_V3", "score": vector}]
    if label:
        rec["database_severity"] = label
    return rec


HIGH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5
MEDIUM_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"  # 5.3


class Workspace:
    """An inventory with SBOMs in a temporary folder."""

    def __init__(self, folder, services, components, accepted=None):
        self.folder = Path(folder)
        ledger.save(self.folder / "app.cdx.json", bom(components))
        data = {"services": [dict(s, sbom="app.cdx.json") if "sbom" not in s and "source" not in s else s
                             for s in services]}
        if accepted is not None:
            data["accepted"] = accepted
        self.inventory = self.folder / "inventory.json"
        ledger.save(self.inventory, data)


class ScoringTests(unittest.TestCase):
    def test_cvss3(self):
        self.assertEqual(scoring.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(scoring.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(scoring.cvss3(MEDIUM_VECTOR), 5.3)
        self.assertEqual(scoring.cvss3(HIGH_VECTOR), 7.5)
        self.assertEqual(scoring.cvss3("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), 0.0)
        self.assertIsNone(scoring.cvss3("CVSS:4.0/AV:N/AC:L"))
        self.assertIsNone(scoring.cvss3("CVSS:3.1/AV:N"))

    def test_versions(self):
        cases = [("4.17.20", "4.17.21", "npm", -1), ("2.0.0-rc1", "2.0.0", "npm", -1), ("1.0", "1.0.0", "pypi", 0),
                 ("1.0a1", "1.0", "pypi", -1), ("1.0.post1", "1.0", "pypi", 1), ("1.1.1w-r1", "1.1.1-r0", "alpine", 1),
                 ("1.1.1a", "1.1.1", "alpine", 1), ("v1.2.10", "v1.2.9", "golang", 1), ("1.0-SNAPSHOT", "1.0", "maven", -1),
                 ("2.0.0-1", "2.0.0", "npm", -1), ("2.0.0-2", "2.0.0-alpha", "npm", -1),
                 ("2.14.1", "2.15.0", "maven", -1), ("3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "debian", -1),
                 ("3.0.11-1~deb12u2", "3.0.11-1", "debian", -1), ("1:1.0-1", "2.0-1", "debian", 1),
                 ("2.36-9+deb12u4", "2.36-9+deb12u10", "debian", -1)]
        for a, b, scheme, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(scoring.compare(a, b, scheme), expected)

    def test_fixed_version_follows_the_installed_branch(self):
        affected = [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.12.2"},
                                                                  {"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]}]
        self.assertEqual(scoring.fixed_version(affected, "2.14.1", "maven"), "2.15.0")
        self.assertEqual(scoring.fixed_version(affected, "2.11.0", "maven"), "2.12.2")
        open_ended = [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]
        self.assertIsNone(scoring.fixed_version(open_ended, "1.0.0", "npm"))
        last = [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.2.0"}]}]}]
        self.assertIsNone(scoring.fixed_version(last, "1.0.0", "npm"))

    def test_reintroduced_advisory_rejects_target_until_next_fix(self):
        events = [{"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "2.0.0"}]
        affected = {"ranges": [{"type": "SEMVER", "events": events}]}
        other = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}]}
        records = [{"affected": [entry]} for entry in (affected, other)]
        def common():
            return [v for v in scoring.upgrade_candidates(records, "1.0.0", "npm")
                    if all(scoring.clears_record(r, v, "npm") for r in records)]
        self.assertEqual(common(), [])
        events.append({"fixed": "2.2.0"})
        self.assertEqual(common(), ["2.2.0"])
        affected["versions"] = ["2.2.0"]
        self.assertEqual(common(), [])

    def test_unknown_ranges_and_inclusive_upper_bound(self):
        def clears(target, span):
            return scoring.clears_record({"affected": [{"ranges": [span]}]}, target, "npm")
        span = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.0.0"}]}
        self.assertFalse(clears("2.0.0", span))
        self.assertTrue(clears("2.0.1", span))
        self.assertFalse(clears("2.0.1", dict(span, type="GIT")))

    def test_rank(self):
        cases = [(("low", True, None, True), "urgent"), (("low", False, None, True), "high"),
                 (("critical", True, None, False), "high"), (("medium", True, None, False), "review"),
                 (("unknown", True, None, False), "review"), (("low", True, None, False), "low"),
                 (("high", False, None, False), "review"), (("medium", False, None, False), "low"),
                 (("medium", True, 0.2, False), "high"), (("medium", False, 0.2, False), "review"),
                 (("critical", True, 0.9, False), "high")]
        for (sev, public, epss, kev), expected in cases:
            with self.subTest(sev=sev, public=public, epss=epss, kev=kev):
                self.assertEqual(scoring.rank(sev, public, epss, kev)[0], expected)
        self.assertIn("EPSS 20%", scoring.rank("medium", True, 0.2)[1])

    def test_alias_groups(self):
        records = [record("GHSA-aaaa", ["CVE-2024-0001"]), record("PYSEC-2024-1", ["CVE-2024-0001"]),
                   record("GHSA-bbbb", ["CVE-2024-0002"])]
        groups = scoring.group(records)
        self.assertEqual(sorted(len(members) for members, _, _ in groups), [1, 2])
        merged = next(ids for members, ids, _ in groups if len(members) == 2)
        self.assertEqual(merged, {"GHSA-AAAA", "PYSEC-2024-1", "CVE-2024-0001"})

    def test_bundled_notices_do_not_merge_cves(self):
        records = [{"id": "DEBIAN-CVE-2026-1", "upstream": ["CVE-2026-0001"]},
                   {"id": "DEBIAN-CVE-2026-2", "upstream": ["CVE-2026-0002"]},
                   {"id": "DSA-1-1", "upstream": ["CVE-2026-0001", "CVE-2026-0002"]},
                   {"id": "DSA-2-1", "upstream": ["CVE-2026-0003", "CVE-2026-0004"]}]
        groups = {members[0]["id"]: related for members, _, related in scoring.group(records)}
        self.assertEqual(groups, {"DEBIAN-CVE-2026-1": ["DSA-1-1"], "DEBIAN-CVE-2026-2": ["DSA-1-1"], "DSA-2-1": []})

    def test_debian_unimportant_is_low_unless_exploited(self):
        self.assertEqual(scoring.rank("critical", True, 0.5, False, 9.8, True)[0], "low")
        self.assertEqual(scoring.rank("critical", True, None, True, 9.8, True)[0], "urgent")


class PackageTests(unittest.TestCase):
    def test_language_keys(self):
        self.assertEqual(packages.key_for(comp("j", "pkg:maven/org.x/core@2.14.1?type=jar"))[0],
                         "pkg:maven/org.x/core@2.14.1")
        self.assertEqual(packages.key_for(comp("n", "pkg:npm/%40babel/traverse@7.22.0"))[0],
                         "pkg:npm/%40babel/traverse@7.22.0")
        self.assertEqual(packages.key_for(comp("c", "pkg:cocoapods/Yoga@1.0"))[1], "cocoapods packages are not covered")
        self.assertEqual(packages.key_for(comp("u", "pkg:npm/unversioned"))[1], "no version")
        self.assertEqual(packages.key_for({"type": "library", "name": "x"})[1], "no package URL")
        self.assertEqual(packages.key_for({"type": "application", "name": "package-lock.json"}), (None, None))

    def test_distribution_packages(self):
        trivy = comp("ssl", "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12.4", properties=[
            {"name": "aquasecurity:trivy:SrcName", "value": "openssl"},
            {"name": "aquasecurity:trivy:SrcVersion", "value": "3.0.11"},
            {"name": "aquasecurity:trivy:SrcRelease", "value": "1~deb12u2"}])
        key = packages.key_for(trivy)[0]
        self.assertEqual(key, "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12")
        self.assertEqual(packages.osv_query(key), {"package": {"name": "openssl", "ecosystem": "Debian:12"},
                                                   "version": "3.0.11-1~deb12u2"})
        syft = comp("g", "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.4?arch=amd64&upstream=glibc&distro=ubuntu-22.04")
        self.assertEqual(packages.ecosystem(packages.key_for(syft)[0]), "Ubuntu:22.04:LTS")
        epoch = comp("e", "pkg:deb/debian/perl@5.36.0-7?epoch=1&distro=debian-12.1")
        self.assertEqual(packages.version(packages.key_for(epoch)[0]), "1:5.36.0-7")
        alpine = comp("a", "pkg:apk/alpine/busybox@1.36.1-r15?arch=x86_64&distro=3.19.1")
        self.assertEqual(packages.ecosystem(packages.key_for(alpine)[0]), "Alpine:v3.19")
        self.assertEqual(packages.key_for(comp("d", "pkg:deb/debian/zlib1g@1.2"))[1],
                         "no distribution release in package URL")
        self.assertIn("not covered", packages.key_for(comp("r", "pkg:rpm/redhat/bash@5.1?distro=redhat-9"))[1])

    def test_sbom_coverage_summary(self):
        components = [comp("a", LODASH), comp("b", "pkg:cocoapods/A@1"), comp("c", "pkg:cocoapods/B@1"),
                      {"type": "operating-system", "name": "debian"}]
        asset = ledger.read_bom(json.dumps(bom(components)).encode())
        self.assertEqual(asset["packages"], [LODASH])
        self.assertEqual(asset["gaps"], ["2 component(s) not assessed, cocoapods packages are not covered (e.g. b, c)"])
        self.assertEqual(asset["dependency_paths"][LODASH], ["app", LODASH])
        self.assertEqual(asset["bom_refs"][LODASH], ["a"])

    def test_affected_entries_for_this_package_only(self):
        affected = [{"package": {"name": "lodash-es", "ecosystem": "npm"}, "ranges": []},
                    {"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": []}]
        self.assertEqual([a["package"]["name"] for a in packages.matching_affected(affected, LODASH)], ["lodash"])
        self.assertEqual(packages.matching_affected(affected[:1], LODASH), [])
        self.assertEqual(packages.matching_affected([{"package": {"name": "lodash", "ecosystem": "PyPI"}}], LODASH), [])
        pypi = [{"package": {"name": "Python_Dateutil", "ecosystem": "PyPI"}}]
        self.assertEqual(len(packages.matching_affected(pypi, "pkg:pypi/python-dateutil@2.8.0")), 1)


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Workspace(self.tmp.name, [{"name": "web", "owner": "me", "exposure": "public"}],
                            [comp("l", LODASH), comp("r", REQUESTS)])
        self.evidence = evidence({
            LODASH: [record("GHSA-aaaa", ["CVE-2021-23337"], "4.17.21", HIGH_VECTOR, summary="Command injection"),
                     record("GHSA-bbbb", ["CVE-2020-28500"], "4.18.0", MEDIUM_VECTOR)],
            REQUESTS: [record("GHSA-cccc", ["CVE-2024-35195"], "2.32.0", label="MODERATE"),
                       record("PYSEC-2024-60", ["CVE-2024-35195"], "2.32.0")]},
            kev={"CVE-2021-23337": {"action": "Patch it.", "ransomware": "Known"}},
            epss={"CVE-2020-28500": {"score": 0.3, "percentile": 0.97, "date": "2026-11-27"}})

    def report(self, ev=None, **kwargs):
        return ledger.run(inventory_path=self.ws.inventory, evidence=ev or self.evidence, endpoints=False, **kwargs)[0]

    def test_merge_rank_and_fix(self):
        report = self.report()
        by_id = {f["advisory"]: f for f in report["findings"]}
        self.assertEqual(len(report["findings"]), 3)  # requests' GHSA and PYSEC are one finding
        self.assertEqual(sorted(by_id["CVE-2024-35195"]["ids"]), ["CVE-2024-35195", "GHSA-cccc", "PYSEC-2024-60"])
        kev = by_id["CVE-2021-23337"]
        self.assertEqual((kev["priority"], kev["ransomware"], kev["cvss"]), ("urgent", True, 7.5))
        self.assertEqual(by_id["CVE-2020-28500"]["priority"], "high")  # medium, public, EPSS 30%
        self.assertEqual(by_id["CVE-2024-35195"]["severity"], "medium")
        plan = {p["package"]: p for p in report["fix_plan"]}
        self.assertEqual((plan[LODASH]["target"], plan[LODASH]["advisories"]), ("4.18.0", 2))
        self.assertEqual(report["fix_plan"][0]["package"], LODASH)

    def test_plan_checks_reintroductions_and_later_fixes(self):
        def advisory(identifier, events):
            return ledger.trim({"id": identifier, "affected": [
                {"package": {"ecosystem": "npm", "name": "lodash"},
                 "ranges": [{"type": "SEMVER", "events": events}]}]}, LODASH)

        events = [{"introduced": "0"}, {"fixed": "4.18.0"}, {"introduced": "5.0.0"}]
        second = advisory("B", [{"introduced": "0"}, {"fixed": "5.1.0"}])
        def plan(events):
            return self.report(evidence({LODASH: [advisory("A", events), second], REQUESTS: []}))["fix_plan"][0]

        conflict = plan(events)
        self.assertEqual((conflict["target"], conflict["advisories"]), (None, 0))
        self.assertTrue(conflict["issue"])
        repaired = plan([{"fixed": "5.2.0"}, *events])  # OSV events can arrive unordered
        self.assertEqual((repaired["target"], repaired["advisories"]), ("5.2.0", 2))

    def test_saved_evidence_without_ranges_cannot_verify_upgrade(self):
        old = {"id": "A", "fixed": "4.18.0"}
        result = self.report(evidence({LODASH: [old], REQUESTS: []}))
        self.assertEqual(result["findings"][0]["fixed"], "4.18.0")
        self.assertEqual(result["fix_plan"][0]["advisories"], 0)
        self.assertIsNone(result["fix_plan"][0]["target"])

    def test_alias_change_is_not_a_new_finding(self):
        first = evidence({LODASH: [record("GHSA-aaaa")], REQUESTS: []})
        later = evidence({LODASH: [record("GHSA-aaaa", ["CVE-2021-23337"])], REQUESTS: []})
        delta = self.report(later, baseline=self.report(first))["changes"]
        self.assertEqual(delta, [])

    def test_upgrade_reads_as_resolved_despite_unassessed_components(self):
        before = self.report()
        ledger.save(self.ws.folder / "app.cdx.json",
                    bom([comp("l", "pkg:npm/lodash@4.17.21"), comp("r", REQUESTS), comp("p", "pkg:cocoapods/A@1")]))
        after = self.report(evidence({"pkg:npm/lodash@4.17.21": [], REQUESTS: self.evidence["packages"][REQUESTS]}),
                            baseline=before)
        statuses = sorted({r["status"] for r in after["changes"]})
        self.assertEqual(statuses, ["no longer observed"])

    def test_vex_export(self):
        accepted = [{"service": "web", "id": "CVE-2024-35195", "reason": "Not reachable", "by": "me",
                     "expires": "2099-01-01", "status": "not_affected", "justification": "code_not_reachable"}]
        ledger.save(self.ws.inventory, dict(ledger.read(self.ws.inventory), accepted=accepted))
        document = acceptance.vex(self.report())
        states = {v["id"]: v["analysis"]["state"] for v in document["vulnerabilities"]}
        self.assertEqual(states, {"CVE-2021-23337": "in_triage", "CVE-2020-28500": "in_triage",
                                  "CVE-2024-35195": "not_affected"})
        refs = [v["affects"][0]["ref"] for v in document["vulnerabilities"]]
        self.assertTrue(all(r.startswith("urn:cdx:11111111-2222-3333-4444-555555555555/1#") for r in refs))

    def test_v1_evidence_still_reads(self):
        old = {"format": "exposure-evidence/1", "source": "OSV and CISA KEV", "fetched": ledger.now().isoformat(),
               "kev_published": ledger.now().isoformat(), "kev": {"CVE-1": "Act."},
               "packages": {LODASH: [{"id": "GHSA-x", "aliases": ["CVE-1"], "summary": "s"}], REQUESTS: []}}
        finding = self.report(old)["findings"][0]
        self.assertEqual((finding["priority"], finding["actions"]), ("urgent", ["Act."]))


class AcceptanceTests(unittest.TestCase):
    def base(self, **finding):
        f = dict(service="web", package=LODASH, advisory="CVE-1", ids=["CVE-1", "GHSA-x"], priority="high", kev=[])
        f.update(finding)
        return {"gaps": [], "findings": [f], "endpoints": {"web": {"checks": {
            "hsts": endpoint.check("fail", "No HSTS", "review", "Add it."),
            "https": endpoint.check("pass", "HTTPS configured")}}}}

    def entry(self, **extra):
        return dict({"service": "web", "id": "GHSA-x", "reason": "Mitigated", "by": "me", "expires": "2027-01-31",
                     "status": "accepted"}, **extra)

    def test_active_expiring_and_expired(self):
        report = acceptance.apply(self.base(), [self.entry()], TODAY)
        self.assertEqual((len(report["findings"]), len(report["accepted"])), (0, 1))
        self.assertEqual(ledger.blocking(report), {"review"})  # the unaccepted HSTS check
        soon = acceptance.apply(self.base(), [self.entry(expires="2026-12-05")], TODAY)
        self.assertIn("expires in 7 day(s)", soon["notices"][0]["text"])
        gone = acceptance.apply(self.base(), [self.entry(expires="2026-11-01")], TODAY)
        self.assertEqual(gone["findings"][0]["acceptance_expired"], "2026-11-01")
        self.assertIn("expired", gone["notices"][0]["text"])

    def test_kev_voids_unless_covered(self):
        report = acceptance.apply(self.base(kev=["CVE-1"]), [self.entry()], TODAY)
        self.assertEqual(len(report["findings"]), 1)
        self.assertIn("now known exploited", report["notices"][0]["text"])
        covered = acceptance.apply(self.base(kev=["CVE-1"]), [self.entry(covers_kev=True)], TODAY)
        self.assertEqual(len(covered["accepted"]), 1)

    def test_kev_override_requires_json_boolean(self):
        for bad in ("false", "true", 0, 1, None, [], {}):
            entry = self.entry(covers_kev=bad)
            with self.subTest(value=bad), self.assertRaisesRegex(ValueError, "covers_kev"):
                acceptance.load("inventory.json", {"accepted": [entry]})
            self.assertTrue(acceptance.apply(self.base(kev=["CVE-1"]), [entry], TODAY)["findings"])
        accepted = acceptance.load("inventory.json", {"accepted": [self.entry(covers_kev=False)]})
        self.assertTrue(acceptance.apply(self.base(kev=["CVE-1"]), accepted, TODAY)["findings"])

    def test_shared_endpoint_acceptance_is_service_scoped(self):
        with tempfile.TemporaryDirectory() as folder:
            inventory = Path(folder) / "inventory.json"
            url = "https://shared.example/"
            services = [dict(name=name, url=url, owner=name, exposure="private") for name in ("web", "api")]
            entry = self.entry(id="response", expires="2099-01-01")
            ledger.save(inventory, dict(services=services, accepted=[entry]))
            obs = {"checks": {"response": endpoint.check("fail", "HTTP 503", "high")}}
            with patch.object(endpoint, "observe", return_value=obs) as observe:
                report, _ = ledger.run(inventory_path=inventory)
            observe.assert_called_once_with(url)
            self.assertIn("accepted", report["endpoints"]["web"]["checks"]["response"])
            self.assertNotIn("accepted", report["endpoints"]["api"]["checks"]["response"])
            self.assertEqual(ledger.gate(report, "high"), 3)

    def test_checks_package_scope_and_unused(self):
        entries = [self.entry(id="hsts", reason="GitHub Pages cannot send HSTS"),
                   self.entry(package="pkg:npm/other"), self.entry(id="CVE-404")]
        report = acceptance.apply(self.base(), entries, TODAY)
        self.assertEqual(report["endpoints"]["web"]["checks"]["hsts"]["accepted"]["by"], "me")
        self.assertEqual(len(report["findings"]), 1)  # scoped to another package
        self.assertEqual(ledger.blocking(report), {"high"})
        unused = [n["text"] for n in report["notices"] if "matches nothing" in n["text"]]
        self.assertEqual(len(unused), 2)

    def test_validation(self):
        for bad in [{"service": "web", "id": "x"}, self.entry(expires="next year"), self.entry(status="ignored"),
                    self.entry(status="not_affected")]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                acceptance.load("inventory.json", {"accepted": [bad]})


def fake_fetch(answers):
    def fetch(url, payload=None, headers=None):
        for prefix, value in answers.items():
            if url.startswith(prefix):
                if isinstance(value, int):
                    raise HTTPError(url, value, "error", None, None)
                return value
        raise AssertionError(f"unexpected request {url}")
    return fetch


DOH = "https://cloudflare-dns.com/dns-query?name=app.example.com&type="


class ExposureTests(unittest.TestCase):
    def test_probe_states(self):
        reachable = fake_fetch({DOH + "AAAA": {"Status": 0}, DOH + "A": {"Status": 0, "Answer": [
            {"type": 5, "data": "edge.example.net."}, {"type": 1, "data": "203.0.114.7"}]},
            "https://internetdb.shodan.io/203.0.114.7": {"ports": [22, 443]}})
        passive = exposure.probe("https://app.example.com/", reachable)
        self.assertEqual(passive["state"], "publicly resolvable")
        self.assertIn("443", passive["evidence"])
        verdict = exposure.assess("private", passive)
        self.assertEqual((verdict["check"]["priority"], verdict["effective"]), ("high", "private"))
        unseen = fake_fetch({DOH + "AAAA": {"Status": 0}, DOH + "A": {"Status": 0, "Answer": [{"type": 1, "data": "203.0.114.7"}]},
                             "https://internetdb.shodan.io/": 404})
        self.assertEqual(exposure.probe("https://app.example.com/", unseen)["state"], "publicly resolvable")
        missing = fake_fetch({DOH: {"Status": 3}})
        self.assertEqual(exposure.probe("https://app.example.com/", missing)["state"], "not public")
        self.assertEqual(exposure.probe("http://10.0.0.5:8080/", fake_fetch({}))["state"], "not public")
        broken = fake_fetch({"https://cloudflare-dns.com": 500, "https://dns.google": 500})
        self.assertEqual(exposure.probe("https://app.example.com/", broken)["state"], "unknown")

    def test_assess(self):
        probed = {"state": "publicly resolvable", "evidence": "address seen"}
        verdict = exposure.assess("private", probed)
        self.assertEqual((verdict["check"]["priority"], verdict["effective"]), ("high", "private"))
        self.assertEqual(exposure.assess("public", {"state": "not public", "evidence": "x"})["check"]["priority"], "review")
        external = exposure.assess("unknown", None, {"vantage": "external", "http_status": 200, "peer": "8.8.8.8"})
        self.assertEqual((external["observed"], external["effective"]), ("internet-reachable", "public"))
        self.assertEqual(exposure.assess("public", probed)["check"]["state"], "pass")

    def test_external_response_requires_public_unicast_peer(self):
        for peer in (None, "invalid", "127.0.0.1", "::1", "10.0.0.1", "100.64.0.1", "fe80::1",
                     "224.0.0.1", "::ffff:127.0.0.1"):
            with self.subTest(peer=peer):
                observation = {"vantage": "external", "http_status": 200, "peer": peer}
                verdict = exposure.assess("private", observation=observation)
                self.assertEqual((verdict["observed"], verdict["effective"]), ("unknown", "private"))
        for vantage, status in (("internal", 200), ("external", None)):
            verdict = exposure.assess("private", observation={"vantage": vantage, "peer": "8.8.8.8",
                                                              "http_status": status})
            self.assertEqual(verdict["observed"], "unknown")

    def test_proven_exposure_raises_dependency_priority(self):
        with tempfile.TemporaryDirectory() as folder:
            ws = Workspace(folder, [{"name": "api", "owner": "me", "exposure": "private",
                                     "url": "https://app.example.com/"}], [comp("l", LODASH)])
            ev = evidence({LODASH: [record("GHSA-aaaa", fixed="4.17.21", vector=HIGH_VECTOR)]})
            obs = {"url": "https://app.example.com/", "observed": "now", "http_status": 200, "peer": "203.0.114.7",
                   "checks": {"https": endpoint.check("pass", "HTTPS configured")}}
            answers = fake_fetch({DOH + "AAAA": {"Status": 0}, DOH + "A": {"Status": 0, "Answer": [
                {"type": 1, "data": "203.0.114.7"}]}, "https://internetdb.shodan.io/": {"ports": [443]}})
            with patch.object(endpoint, "observe", return_value=obs), patch.object(ledger, "fetch", answers):
                report, _ = ledger.run(inventory_path=ws.inventory, evidence=ev, probe=True, vantage="external")
            self.assertEqual(report["exposure"]["api"]["check"]["priority"], "urgent")
            self.assertEqual(report["findings"][0]["priority"], "high")  # ranked as public, not private
            self.assertEqual(ledger.gate(report, "urgent"), 3)


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Workspace(self.tmp.name, [{"name": "web", "owner": "me", "exposure": "public"}], [comp("l", LODASH)])
        self.state = Path(self.tmp.name) / "state"

    def watch(self, ev, sent, side_effect=None, extra=()):
        argv = ["ledger", "watch", str(self.ws.inventory), "--state", str(self.state), "--no-refresh-sbom",
                "--webhook", "https://hooks.example/x", *extra]
        refresh = {"side_effect": ev} if isinstance(ev, Exception) else {"return_value": ev}
        with patch.object(sys, "argv", argv), patch.object(ledger, "refresh", **refresh), \
                patch.object(notify, "webhook", side_effect=lambda text, *a: sent.append(text) if not side_effect
                             else (_ for _ in ()).throw(side_effect)), contextlib.redirect_stdout(io.StringIO()):
            return ledger.main()

    def test_alerts_only_on_change_and_retries_failed_delivery(self):
        sent = []
        one = evidence({LODASH: [record("GHSA-aaaa", fixed="4.17.21", vector=HIGH_VECTOR, summary="First")]})
        self.watch(one, sent)
        self.assertEqual(len(sent), 1)
        self.assertIn("baseline", sent[0])
        self.watch(one, sent)
        self.assertEqual(len(sent), 1)  # nothing changed, nothing sent
        two = evidence({LODASH: one["packages"][LODASH] + [record("GHSA-bbbb", vector=HIGH_VECTOR, summary="Second")]})
        generated = ledger.read(self.state / "latest.json")["generated"]
        with self.assertRaises(OSError):
            self.watch(two, sent, side_effect=OSError("webhook down"))
        self.assertEqual(ledger.read(self.state / "latest.json")["generated"], generated)  # state not advanced
        self.watch(two, sent)
        self.assertEqual(len(sent), 2)
        self.assertIn("NEW HIGH web: npm lodash 4.17.20 GHSA-bbbb", sent[1])

    def test_first_run_checks_reach_delivery_and_respect_acceptances(self):
        data = ledger.read(self.ws.inventory)
        data["services"][0]["url"] = "https://fixture.example/"
        data["accepted"] = [dict(service="web", id="response", reason="Fixture", by="ops", expires="2099-01-01")]
        ledger.save(self.ws.inventory, data)
        obs = dict(url="https://fixture.example/", checks={
            "certificate": endpoint.check("fail", "Certificate expired", "high"),
            "response": endpoint.check("unknown", "Waived response", "high"),
            "hsts": endpoint.check("fail", "Review HSTS", "review")})
        sent = []
        with patch.object(endpoint, "observe", return_value=obs):
            self.watch(evidence({LODASH: []}), sent)
            self.watch(evidence({LODASH: []}), sent)
        self.assertEqual(len(sent), 1)
        self.assertIn("ENDPOINT HIGH web certificate: Certificate expired", sent[0])
        self.assertIn("open checks: high 1, review 1", sent[0])
        self.assertNotIn("Waived response", sent[0])
        self.assertNotIn("Review HSTS", sent[0])

    def test_strict_watch_exit_codes(self):
        sent = []
        args = ("--require-complete", "--fail-on", "high")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.watch(evidence({}), sent, extra=args), 4)
            self.assertEqual(self.watch(OSError("offline"), sent, extra=args), 4)
        high = evidence({LODASH: [record("GHSA-test", vector=HIGH_VECTOR)]})
        self.assertEqual(self.watch(high, sent, extra=args), 3)
        self.assertIsNone(self.watch(evidence({LODASH: []}), sent, extra=args))

    def test_feed_outage_keeps_findings_and_alerts_once(self):
        sent = []
        one = evidence({LODASH: [record("GHSA-aaaa", vector=HIGH_VECTOR)]})
        self.watch(one, sent)
        self.assertEqual(self.watch(OSError("OSV down"), sent), 1)
        self.assertEqual(len(ledger.read(self.state / "latest.json")["findings"]), 1)
        self.assertIn("Advisory sync incomplete", sent[1])
        self.watch(OSError("OSV down"), sent)
        self.assertEqual(len(sent), 2)  # the outage notice is not repeated
        self.watch(one, sent)
        self.assertEqual(len(sent), 2)  # recovery with the same findings is quiet


class SbomGenTests(unittest.TestCase):
    def test_generates_with_a_fake_trivy(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            tools, project = folder / "bin", folder / "project"
            tools.mkdir()
            project.mkdir()
            log = folder / "argv.json"
            script = tools / "trivy"
            script.write_text(f"#!{sys.executable}\nimport json, sys\n"
                              f"json.dump(sys.argv[1:], open({str(log)!r}, 'w'))\n"
                              "out = sys.argv[sys.argv.index('--output') + 1]\n"
                              f"json.dump({json.dumps(bom([comp('l', LODASH)]))}, open(out, 'w'))\n")
            script.chmod(0o755)
            inventory = folder / "inventory.json"
            ledger.save(inventory, {"services": [{"name": "app", "owner": "me", "exposure": "public",
                                                  "source": "project"}]})
            with patch.dict(os.environ, {"PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"}):
                self.assertEqual(sbomgen.generate_all(inventory, ledger.read(inventory)), {})
            argv = ledger.read(log)
            self.assertEqual((argv[0], argv[-1]), ("fs", str(project.resolve())))
            self.assertEqual(ledger.inventory(inventory)["app"]["packages"], [LODASH])
            with self.assertRaises(ValueError):
                sbomgen.generate("source", "--config=evil", folder / "x.json", "trivy")

    def test_missing_sbom_explains_the_next_step(self):
        with tempfile.TemporaryDirectory() as folder:
            inventory = Path(folder) / "inventory.json"
            ledger.save(inventory, {"services": [{"name": "app", "owner": "me", "exposure": "public", "image": "x:1"}]})
            with self.assertRaisesRegex(ValueError, "ledger.py sbom"):
                ledger.inventory(inventory)


if __name__ == "__main__":
    unittest.main()
