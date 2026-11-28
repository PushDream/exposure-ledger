"""SARIF 2.1.0 output for GitHub code scanning and other SARIF readers.

Every open finding becomes a result whose rule is the advisory. Failing endpoint, exposure and
attack-surface checks become results too. Accepted items are included with a suppression that
carries the recorded reason, so a reader can show the decision instead of a fresh alert.

The level comes from the ledger's priority, not from raw severity: a critical CVE on a private
service can be a warning while a high one on a public service is an error. GitHub's severity
column reads the rule's security-severity, set from the highest priority the rule reached.

Results point at the service's entry in the inventory file, which is the file that says where the
service runs and how exposed it is. Each result has a fingerprint built from the service, the
package without its version, and the advisory, so an upgrade that is still affected keeps the
same alert instead of closing it and opening another.
"""
import hashlib
import json
import os
from pathlib import Path

import packages
from scoring import LEVELS

VERSION = "2.1.0"
SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO = "https://github.com/PushDream/exposure-ledger"
LEVEL = {"urgent": "error", "high": "error", "review": "warning", "low": "note"}
SECURITY_SEVERITY = {"urgent": "9.5", "high": "8.0", "review": "5.0", "low": "2.0"}
FINGERPRINT = "exposureLedger/v1"


def _help_uri(identifier):
    if identifier.upper().startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{identifier}"
    return f"https://osv.dev/vulnerability/{identifier}"


def _digest(*parts):
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


class _Places:
    """Map services to a file URI and line, relative to the working directory when possible."""

    def __init__(self, inventory_path):
        self.uri, self.lines = None, []
        if inventory_path:
            path = Path(inventory_path)
            relative = os.path.relpath(path.resolve(), Path.cwd())
            self.uri = Path(path if relative.startswith("..") else relative).as_posix()
            try:
                self.lines = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                self.lines = []

    def line(self, *needles):
        for needle in needles:
            for number, text in enumerate(self.lines, 1):
                if needle in text:
                    return number
        return 1

    def location(self, service=None, fallback=None, key='"surface"'):
        uri = self.uri or fallback or "inventory"
        number = self.line(f'"name": {json.dumps(service)}', f'"name":{json.dumps(service)}') if service \
            else self.line(key)
        return [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": number}}}]


def _suppression(entry):
    text = f"{entry['reason']} (decided by {entry['by']}, review by {entry['expires']})"
    return [{"kind": "external", "status": "accepted", "justification": text}]


def _finding_text(f):
    name = packages.label(f["package"])
    if f.get("malicious"):
        action = "Remove it and treat systems that installed it as compromised."
    elif f.get("fixed"):
        action = f"Fix: upgrade to {f['fixed']}."
    else:
        action = "No fixed version is published yet."
    return (f"{name} on {f['service']} has {f['advisory']}: {f.get('summary') or f['advisory']}. "
            f"Priority {f['priority']}: {f['reason']}. {action}")


def _checks(report):
    """Every failing check, accepted or not: (kind, service or target, key, check)."""
    for service, observation in report.get("endpoints", {}).items():
        for key, check in observation["checks"].items():
            if check.get("priority") and check["state"] != "pass":
                yield "endpoint", service, key, check
    for service, value in report.get("exposure", {}).items():
        check = value["check"]
        if check.get("priority") and check["state"] != "pass":
            yield "exposure", service, "exposure", check
    for finding in (report.get("surface") or {}).get("findings", []):
        yield "surface", finding["target"], finding["id"], finding


def document(report, inventory_path=None):
    places = _Places(inventory_path)
    rules, results = {}, []

    def rule(identifier, short, full, uri, priority, tags):
        current = rules.get(identifier)
        if current is None:
            current = rules[identifier] = {
                "id": identifier, "name": identifier,
                "shortDescription": {"text": short[:1024]}, "fullDescription": {"text": full[:4096]},
                "helpUri": uri, "help": {"text": f"{full}\n{uri}", "markdown": f"{full}\n\n[{identifier}]({uri})"},
                "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY[priority], "priority": priority}}
        elif LEVELS.index(priority) < LEVELS.index(current["properties"]["priority"]):
            current["properties"].update(priority=priority, **{"security-severity": SECURITY_SEVERITY[priority]})

    for finding in report.get("findings", []) + report.get("accepted", []):
        advisory = finding["advisory"]
        tags = ["security", "vulnerability", "dependency"] + (["malicious-package"] if finding.get("malicious") else [])
        if finding.get("kev"):
            tags.append("known-exploited")
        summary = finding.get("summary") or advisory
        rule(advisory, summary, f"{advisory}: {summary}", _help_uri(advisory), finding["priority"], tags)
        result = {
            "ruleId": advisory, "level": LEVEL[finding["priority"]], "message": {"text": _finding_text(finding)},
            "locations": places.location(finding["service"]),
            "partialFingerprints": {FINGERPRINT: _digest(finding["service"], packages.base(finding["package"]),
                                                          advisory)},
            "properties": {key: finding.get(key) for key in
                           ("service", "package", "priority", "reason", "severity", "cvss", "fixed", "kev",
                            "malicious", "first_seen", "due", "overdue_days") if finding.get(key) is not None}}
        if finding.get("ids"):
            result["properties"]["ids"] = finding["ids"]
        if finding.get("epss"):
            result["properties"]["epss"] = finding["epss"]["score"]
        if finding.get("acceptance"):
            result["suppressions"] = _suppression(finding["acceptance"])
        results.append(result)

    for kind, target, key, check in _checks(report):
        identifier = f"{kind}/{key}" if kind != "exposure" else "exposure"
        text = check.get("detail") or identifier
        action = check.get("action") or ""
        rule(identifier, f"{kind} check {key}", f"{text}. {action}".strip(), INFO, check["priority"],
             ["security", kind])
        service = target if kind != "surface" else None
        level = LEVEL[check["priority"]]
        if check["state"] != "fail" and level == "error":
            level = "warning"  # not observed failing: the check could not reach a verdict
        result = {"ruleId": identifier, "level": level,
                  "message": {"text": f"{target}: {text}. {action}".strip()},
                  "locations": places.location(service, fallback=target),
                  "partialFingerprints": {FINGERPRINT: _digest(kind, target, key)},
                  "properties": {"target": target, "priority": check["priority"], "state": check["state"]}}
        if check.get("accepted"):
            result["suppressions"] = _suppression(check["accepted"])
        results.append(result)

    notes = [*(report.get("gaps") or []),
             *(f"{name}: {gap}" for name, asset in sorted(report.get("services", {}).items())
               for gap in asset.get("gaps", [])),
             *(f"surface: {gap}" for gap in (report.get("surface") or {}).get("gaps", []))]
    invocation = {"executionSuccessful": True, "endTimeUtc": report["generated"],
                  "toolExecutionNotifications": [{"level": "warning", "message": {"text": f"Coverage gap: {note}"}}
                                                 for note in notes]}
    driver = {"name": "Exposure Ledger", "informationUri": INFO, "rules": [rules[k] for k in sorted(rules)]}
    return {"$schema": SCHEMA, "version": VERSION,
            "runs": [{"tool": {"driver": driver}, "invocations": [invocation], "results": results,
                      "properties": {"source": report.get("source"), "generated": report["generated"]}}]}
