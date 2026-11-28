"""Offline release sequences with independent expected findings, fixes, transitions and notices."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ledger
import notify

# Declared ground truth. Both advisories return in the 2.x line, with different fix boundaries.
# Feed membership simulates exact-version OSV responses; detection is compared live separately.
AFFECTED = {"1.0.0": ["A", "B"], "1.1.0": ["B"], "1.2.0": [], "2.0.0": ["A", "B"],
            "2.1.0": ["A"], "2.2.0": []}
EVENTS = {"A": [("introduced", "0"), ("fixed", "1.1.0"), ("introduced", "2.0.0"), ("fixed", "2.2.0")],
          "B": [("introduced", "0"), ("fixed", "1.2.0"), ("introduced", "2.0.0"), ("fixed", "2.1.0")]}


def snapshot(folder, version, previous=None, fault=None):
    stamp = ledger.now()
    key = f"pkg:npm/demo@{version}"
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"timestamp": stamp.isoformat()}, "components": [
               {"type": "library", "name": "demo", "version": version, "purl": key}]}
    if fault == "incomplete":
        bom["compositions"] = [{"aggregate": "incomplete"}]
    path = folder / "inventory.json"
    ledger.save(folder / "app.cdx.json", bom)
    digest = hashlib.sha256((folder / "app.cdx.json").read_bytes()).hexdigest()
    ledger.save(folder / "build.json", dict(release_id=version, sbom_sha256=digest))
    observed = stamp - dt.timedelta(days=2) if fault == "stale" else stamp
    ledger.save(folder / "runtime.json", dict(service="web", environment="production",
                release_id="old" if fault == "rollout pending" else version, observed_at=observed.isoformat()))
    service = dict(name="web", owner="ops", exposure="public", sbom="app.cdx.json")
    if fault != "artifact only":
        service["deployment"] = dict(environment="production", build="build.json", runtime="runtime.json")
    ledger.save(path, {"services": [service]})
    records = [ledger.trim({"id": id_, "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"name": "demo", "ecosystem": "npm"},
                              "ranges": [{"type": "SEMVER", "events": [dict([e]) for e in EVENTS[id_]]}]}]},
                key) for id_ in AFFECTED[version]]
    evidence = dict(format="exposure-evidence/2", source="benchmark", fetched=stamp.isoformat(),
                    kev_published=stamp.isoformat(), kev={}, packages={} if fault == "missing lookup" else {key: records})
    return ledger.run(inventory_path=path, evidence=evidence, baseline=previous, endpoints=False)[0]


def benchmark():
    changed, absent, uncertain = "still affected after version change", "absent from deployed release", "coverage uncertain"
    # Each sequence has an independently declared oracle for the final report.
    cases = [
        ("successful rollout", [("1.0.0", None), ("1.2.0", None)], [], [absent, absent], None),
        ("partial patch", [("1.0.0", None), ("1.1.0", None)], ["B"], [absent, changed], "1.2.0"),
        ("reintroduction", [("1.2.0", None), ("2.0.0", None)], ["A", "B"], ["newly observed"]*2, "2.2.0"),
        ("incomplete inventory", [("1.0.0", None), ("1.2.0", "incomplete")], [], [uncertain]*2, None),
        ("new release lookup missing", [("1.0.0", None), ("2.0.0", "missing lookup")], [], [uncertain]*2, None),
        ("built only", [("1.0.0", "artifact only"), ("1.2.0", "artifact only")], [], ["no longer observed"]*2, None),
        ("rollout pending", [("1.0.0", None), ("1.2.0", "rollout pending")], [], [uncertain]*2, None),
        ("rollout confirmed later", [("1.0.0", None), ("1.2.0", "rollout pending"), ("1.2.0", None)], [], [absent]*2, None),
        ("stale runtime receipt", [("1.0.0", None), ("1.2.0", "stale")], [], [uncertain]*2, None),
        ("both still present", [("1.0.0", None), ("2.0.0", None)], ["A", "B"], [changed]*2, "2.2.0"),
    ]
    totals = dict(cases=len(cases), passed=0, missed_with_lookup=0, known_affected_without_lookup=0, unexpected_findings=0,
                  false_deployment_resolutions=0, incorrect_fix_plans=0, incorrect_transitions=0,
                  incorrect_resolution_alerts=0)
    with tempfile.TemporaryDirectory() as directory:
        for name, stages, findings, statuses, fix in cases:
            report = None
            for version, fault in stages:
                report = snapshot(Path(directory), version, report, fault)
            seen = sorted(f["advisory"] for f in report["findings"])
            observed = sorted(r["status"] for r in report["changes"])
            targets = [p["target"] for p in report["fix_plan"]]
            message, _ = notify.compose(report, False, "high", set())
            if fault == "missing lookup":
                totals["known_affected_without_lookup"] += len(set(AFFECTED[version]) - set(seen))
            errors = dict(missed_with_lookup=len(set(findings)-set(seen)), unexpected_findings=len(set(seen)-set(findings)),
                          incorrect_fix_plans=int(targets != ([fix] if fix else [])),
                          incorrect_transitions=int(observed != sorted(statuses)),
                          false_deployment_resolutions=max(0, observed.count(absent)-statuses.count(absent)),
                          incorrect_resolution_alerts=int((message or "").count("ABSENT FROM DEPLOYED RELEASE") != statuses.count(absent)))
            for k, v in errors.items():
                totals[k] += v
            ok = not any(errors.values())
            totals["passed"] += ok
            print(f"{'PASS' if ok else 'FAIL'}  {name}")
            if not ok:
                print(seen, observed, targets, errors)
    return totals


if __name__ == "__main__":
    result = benchmark()
    print(json.dumps(result, indent=2))
    sys.exit(int(result["passed"] != result["cases"]))
