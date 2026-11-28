"""Accepted risks recorded in the inventory, and CycloneDX VEX export.

An acceptance is an owner's decision about one finding or check: who made it, why, and until
when. Expired acceptances return the finding to the open list. An acceptance never covers a
vulnerability that is in CISA KEV unless it says so explicitly with "covers_kev": true.
"""
import datetime as dt
import json
from pathlib import Path
import uuid

import packages
from surface import SURFACE_ID

JUSTIFICATIONS = {"code_not_present", "code_not_reachable", "requires_configuration",
                  "requires_dependency", "requires_environment", "protected_by_compiler",
                  "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control"}
WARN_DAYS = 14


def load(inventory_path, data):
    raw = data.get("accepted", [])
    if isinstance(raw, str):
        raw = json.loads((Path(inventory_path).parent / raw).read_bytes())
    if not isinstance(raw, list):
        raise ValueError("accepted must be a list or a path to a JSON list")
    entries = []
    for index, entry in enumerate(raw, 1):
        where = f"acceptance {index}"
        if not isinstance(entry, dict):
            raise ValueError(f"{where} must be an object")
        for field in ("service", "id", "reason", "by", "expires"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"{where} needs {field}")
        try:
            expires = dt.date.fromisoformat(entry["expires"])
        except ValueError:
            raise ValueError(f"{where}: expires must be a date such as 2027-03-31") from None
        for flag in ("covers_kev", "covers_malicious"):
            if flag in entry and not isinstance(entry[flag], bool):
                raise ValueError(f"{where}: {flag} must be a JSON boolean")
        status = entry.get("status", "accepted")
        if status not in ("accepted", "not_affected"):
            raise ValueError(f"{where}: status must be accepted or not_affected")
        if status == "not_affected" and entry.get("justification") not in JUSTIFICATIONS:
            raise ValueError(f"{where}: not_affected needs a justification: {', '.join(sorted(JUSTIFICATIONS))}")
        entries.append(dict(entry, status=status, expires=expires.isoformat()))
    return entries


CHECK_IDS = {"https", "response", "certificate", "expiry", "hsts"}


def _section(entry):
    identifier = entry["id"].lower()
    if SURFACE_ID.fullmatch(identifier):
        return "surface"
    if identifier in CHECK_IDS:
        return "endpoints"
    return "exposure" if identifier == "exposure" else "findings"


def _checked(report):
    """Report sections this run actually assessed."""
    sections = {name for name in ("endpoints", "exposure", "surface") if report.get(name)}
    if report.get("source") not in ("Endpoint checks only", "Surface only"):
        sections.add("findings")
    return sections


def _package_matches(entry, key):
    if not entry.get("package"):
        return True
    if packages.base(entry["package"]) != packages.base(key):
        return False
    pinned = packages.parse(entry["package"])
    return not (pinned and pinned["version"]) or pinned["version"] == packages.parse(key)["version"]


def apply(report, entries, today=None):
    today = today or dt.date.today()
    notices, used = [], set()

    def find(service, ids, key=None):
        for index, entry in enumerate(entries):
            if entry["service"] in (service, "*") and entry["id"].upper() in ids and (
                    key is None or _package_matches(entry, key)) and (key is not None or not entry.get("package")):
                return index, entry
        return None, None

    def note(kind, entry, service, text):
        notices.append(dict(key=f"{kind}:{entry['service']}:{entry['id']}:{entry['expires']}:{service}", text=text))

    def decide(index, entry, service, target):
        """True when the acceptance applies; records notices either way."""
        used.add(index)
        label = f"{entry['id']} on {service}"
        expires = dt.date.fromisoformat(entry["expires"])
        if target.get("kev") and entry.get("covers_kev") is not True:
            target["acceptance_void"] = "now known exploited (CISA KEV)"
            note("kev", entry, service, f"Acceptance of {label} no longer applies: it is now known exploited (CISA KEV).")
            return False
        if target.get("malicious") and entry.get("covers_malicious") is not True:
            target["acceptance_void"] = "malicious package"
            note("malicious", entry, service, f"Acceptance of {label} does not apply: the package is malicious.")
            return False
        if expires < today:
            target["acceptance_expired"] = entry["expires"]
            note("expired", entry, service, f"Acceptance of {label} expired on {entry['expires']}.")
            return False
        days = (expires - today).days
        if days <= WARN_DAYS:
            note("expiring", entry, service, f"Acceptance of {label} expires in {days} day(s), on {entry['expires']}.")
        return True

    open_findings, accepted = [], []
    for finding in report.get("findings", []):
        ids = {i.upper() for i in finding.get("ids") or [finding["advisory"]]}
        index, entry = find(finding["service"], ids, finding["package"])
        if entry is not None and decide(index, entry, finding["service"], finding):
            finding["acceptance"] = entry
            accepted.append(finding)
        else:
            open_findings.append(finding)
    report["findings"], report["accepted"] = open_findings, accepted

    checks = [(service, key, value) for service, obs in report.get("endpoints", {}).items()
              for key, value in obs["checks"].items()]
    checks += [(service, "exposure", value["check"]) for service, value in report.get("exposure", {}).items()]
    checks += [(f["target"], f["id"], f) for f in (report.get("surface") or {}).get("findings", [])]
    for service, key, value in checks:
        if value["state"] == "pass":
            continue
        index, entry = find(service, {key.upper()})
        if entry is not None and decide(index, entry, service, value):
            value["accepted"] = entry

    if not report.get("gaps"):  # with incomplete evidence an unmatched entry may still be needed
        for index, entry in enumerate(entries):
            if index not in used and _section(entry) in _checked(report):
                note("unused", entry, entry["service"],
                     f"Acceptance of {entry['id']} on {entry['service']} matches nothing in this report; "
                     "remove it if the issue is gone.")
    report["notices"] = report.get("notices", []) + notices
    return report


def _source(identifier):
    if identifier.upper().startswith("CVE-"):
        return {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{identifier}"}
    return {"name": "OSV", "url": f"https://osv.dev/vulnerability/{identifier}"}


def vex(report, service=None):
    """A CycloneDX 1.6 VEX document for one service's dependency findings."""
    findings = report.get("findings", []) + report.get("accepted", [])
    services = sorted({f["service"] for f in findings})
    if service is None:
        if len(services) > 1:
            raise ValueError("the report covers several services; choose one with --service: " + ", ".join(services))
        service = services[0] if services else next(iter(report.get("services", {})), None)
    if service not in report.get("services", {}):
        raise ValueError(f"no service named {service!r} in the report")
    asset = report["services"][service]
    serial, version = asset.get("sbom_serial"), asset.get("sbom_version") or 1
    vulnerabilities, components = [], {}
    for finding in (f for f in findings if f["service"] == service):
        key = finding["package"]
        refs = (asset.get("bom_refs") or {}).get(key) or []
        if serial and refs:
            affects = [{"ref": f"urn:cdx:{serial.removeprefix('urn:uuid:')}/{version}#{ref}"} for ref in refs]
        else:
            affects = [{"ref": key}]
            component = {"type": "library", "bom-ref": key, "name": packages.label(key)}
            if not packages.is_os(key):
                component["purl"] = key
            components[key] = component
        entry = finding.get("acceptance")
        if entry and entry["status"] == "not_affected":
            analysis = {"state": "not_affected", "justification": entry["justification"]}
        elif entry:
            analysis = {"state": "exploitable", "response": ["will_not_fix"]}
        else:
            analysis = {"state": "in_triage"}
        if entry:
            analysis["detail"] = f"{entry['reason']} (decided by {entry['by']}, review by {entry['expires']})"
        item = {"bom-ref": f"{key}|{finding['advisory']}", "id": finding["advisory"],
                "source": _source(finding["advisory"]), "affects": affects, "analysis": analysis}
        others = [i for i in finding.get("ids") or [] if i.upper() != finding["advisory"].upper()]
        if others:
            item["references"] = [{"id": i, "source": _source(i)} for i in others]
        if finding.get("cvss") is not None:
            vector = finding.get("cvss_vector") or ""
            item["ratings"] = [{"score": finding["cvss"], "severity": finding["severity"],
                                "method": "CVSSv31" if vector.startswith("CVSS:3.1") else "CVSSv3",
                                "vector": vector}]
        elif finding.get("severity") not in (None, "unknown"):
            item["ratings"] = [{"severity": finding["severity"], "method": "other"}]
        if finding.get("summary"):
            item["description"] = finding["summary"]
        if finding.get("fixed"):
            item["recommendation"] = f"Review the reported fix at version {finding['fixed']}."
        vulnerabilities.append(item)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
           "version": 1,
           "metadata": {"timestamp": report["generated"],
                        "tools": {"components": [{"type": "application", "name": "Exposure Ledger"}]},
                        "component": {"type": "application", "name": service, "bom-ref": service}},
           "vulnerabilities": vulnerabilities}
    if components:
        bom["components"] = list(components.values())
    return bom
