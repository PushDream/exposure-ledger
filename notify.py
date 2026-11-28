"""Change alerts for scheduled runs, sent to Telegram, a webhook, or standard output."""
from collections import Counter
import json
from urllib.request import Request, urlopen

import packages
from scoring import LEVELS

TELEGRAM_LIMIT = 4000


def open_checks(report):
    for service, observation in report.get("endpoints", {}).items():
        for key, check in observation["checks"].items():
            if check.get("priority") and not check.get("accepted") and check["state"] != "pass":
                yield "endpoint", service, key, check
    for service, exposure in report.get("exposure", {}).items():
        check = exposure["check"]
        if check.get("priority") and not check.get("accepted") and check["state"] != "pass":
            yield "exposure", service, "exposure", check
    for finding in (report.get("surface") or {}).get("findings", []):
        if not finding.get("accepted"):
            yield "surface", finding["target"], finding["id"], finding


def surface_line(row):
    if row["kind"] == "host":
        return f"SURFACE {row['target']} {row['change']}"
    return f"SURFACE port {row['port']} {row['change']} on {row['target']}"


def counts(report):
    tally = Counter(f["priority"] for f in report.get("findings", []))
    text = " · ".join(f"{level} {tally.get(level, 0)}" for level in LEVELS)
    if report.get("accepted"):
        text += f" · accepted {len(report['accepted'])}"
    if report.get("pending_findings"):
        text += f" · pending verification {len(report['pending_findings'])}"
    checks = Counter(c["priority"] for _, _, _, c in open_checks(report))
    if checks:
        text += " · open checks: " + ", ".join(f"{level} {checks[level]}" for level in LEVELS if checks[level])
    return text


def summary(report):
    tally = Counter(f["priority"] for f in report.get("findings", []))
    checks = Counter(c["priority"] for _, _, _, c in open_checks(report))
    return dict(open_checks={level: checks[level] for level in LEVELS}, open={level: tally.get(level, 0) for level in LEVELS}, accepted=len(report.get("accepted", [])),
                generated=report.get("generated"))


def finding_line(prefix, row):
    if row.get("malicious"):
        prefix = prefix.replace("URGENT", "MALICIOUS PACKAGE")
        return f"{prefix} {row['service']}: {packages.label(row['package'])} {row['advisory']} — remove it"
    fix = f" — fix: upgrade to {row['fixed']}" if row.get("fixed") else ""
    return (f"{prefix} {row['service']}: {packages.label(row['package'])} {row['advisory']}"
            f" — {row.get('summary') or row['advisory']}{fix}")


def change_line(row):
    line = _change_line(row)
    if row.get("days_open") is not None:
        line += f" (open {row['days_open']} day(s))"
    return line


def _change_line(row):
    before = row.get("previous_packages", [])
    after = row.get("current_packages", [])
    if row["status"] == "still affected after version change":
        def versions(keys):
            return ", ".join(packages.version(k) for k in keys)
        return (f"STILL AFFECTED {row['service']}: {packages.osv_name(row['package'])} "
                f"{versions(before)} -> {versions(after)} {row['advisory']} [{row['priority']}]")
    if row["status"] == "absent from deployed release":
        return f"ABSENT FROM DEPLOYED RELEASE {row['service']}: {row['advisory']} ({row['running_release']})"
    if row["status"] == "no longer observed":
        return f"ABSENT FROM SBOM {row['service']}: {packages.label(row['package'])} {row['advisory']}"
    return f"{row['status']} {row['service']}: {packages.label(row['package'])} {row['advisory']}"


def _within(priority, threshold):
    return priority in LEVELS and LEVELS.index(priority) <= threshold


def compose(report, first, alert_on, sent):
    """(message or None, notice keys to remember as sent)."""
    threshold = LEVELS.index(alert_on)
    notices = report.get("notices", [])
    current = {n["key"] for n in notices}
    fresh = [n for n in notices if n["key"] not in sent]
    lines = []
    if first:
        lines.append(f"Baseline recorded for {len(report.get('services', {}))} service(s).")
        for kind, service, key, check in sorted(open_checks(report), key=lambda item: LEVELS.index(item[3]["priority"])):
            if _within(check["priority"], threshold):
                lines.append(f"{kind.upper()} {check['priority'].upper()} {service} {key}: {check['detail']}")
        for f in [f for f in report.get("findings", []) if _within(f["priority"], threshold)][:10]:
            lines.append(finding_line(f["priority"].upper(), f))
        for plan in report.get("fix_plan", [])[:3]:
            if plan.get("remove"):
                lines.append(f"Remove first: {packages.label(plan['package'])} (malicious package)")
            elif plan.get("target"):
                lines.append(f"Fix first: {packages.label(plan['package'])} -> {plan['target']} "
                             f"clears {plan['advisories']} advisory(ies)")
    else:
        for row in report.get("changes", []):
            status, priority = row["status"], row.get("priority")
            if status == "newly observed" and _within(priority, threshold):
                lines.append(finding_line(f"NEW {priority.upper()}", row))
            elif status.startswith("priority "):
                old, new = status.removeprefix("priority ").split(" -> ")
                if LEVELS.index(new) < LEVELS.index(old) and _within(new, threshold):
                    lines.append(finding_line(f"RAISED {old}->{new}", row))
            elif status == "acceptance ended" and _within(priority, threshold):
                lines.append(finding_line(f"ACCEPTANCE ENDED {priority.upper()}", row))
            elif status in {"still affected after version change", "no longer observed", "no longer observed for version",
                            "absent from deployed release", "coverage uncertain"} and not row.get("was_accepted") and _within(priority, threshold):
                lines.append(change_line(row))
        for row in report.get("endpoint_changes", []):
            lines.append(f"ENDPOINT {row['service']} {row['check']}: {row['before']} -> {row['after']}")
        for row in report.get("exposure_changes", []):
            lines.append(f"EXPOSURE {row['service']}: {row['before']} -> {row['after']}")
        for row in report.get("surface_changes", []):
            lines.append(surface_line(row))
    lines += [n["text"] for n in fresh]
    if not lines:
        return None, sent & current
    header = "Exposure Ledger: baseline" if first else "Exposure Ledger: changes since the last run"
    text = "\n".join([header, *lines, f"Open now: {counts(report)}"])
    return text, current


def telegram(text, token, chat_id):
    if len(text) > TELEGRAM_LIMIT:
        text = text[:TELEGRAM_LIMIT - 40].rsplit("\n", 1)[0] + "\n… (truncated; see the saved report)"
    body = json.dumps({"chat_id": chat_id, "text": text, "disable_web_page_preview": True}).encode()
    request = Request(f"https://api.telegram.org/bot{token}/sendMessage", data=body,
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=20) as response:
        if not json.load(response).get("ok"):
            raise ValueError("Telegram did not accept the message")


def webhook(text, url, style, report_summary):
    if style == "slack":
        payload = {"text": text}
    elif style == "discord":
        payload = {"content": text[:1990]}
    else:
        payload = {"text": text, "summary": report_summary}
    request = Request(url, data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json", "User-Agent": "ExposureLedger/2"})
    with urlopen(request, timeout=20):
        pass
