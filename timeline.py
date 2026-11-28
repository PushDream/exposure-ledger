"""How long findings have been open, deadlines per priority, and time to fix.

Ages follow a vulnerability through version changes: findings are matched with tracking.groups,
so an upgrade that is still affected keeps the original first-seen date. A deadline counts from
when a finding reached its current priority.
"""
from collections import Counter
import datetime as dt
import json
from pathlib import Path
from statistics import median

import notify
import packages
import tracking
from scoring import LEVELS

DEADLINES = {"urgent": 7, "high": 30, "review": 90, "low": None}
ALERT_LEVELS = {"urgent", "high"}  # overdue lower priorities are reported, not alerted
FIXED = {"no longer observed", "absent from deployed release"}
HISTORY_DAYS = 365


def policy(data):
    raw = (data or {}).get("deadlines", {})
    if not isinstance(raw, dict) or set(raw) - set(LEVELS):
        raise ValueError(f"deadlines must map priorities ({', '.join(LEVELS)}) to days or null")
    for level, days in raw.items():
        if days is not None and (not isinstance(days, int) or isinstance(days, bool) or days < 0):
            raise ValueError(f"deadline for {level} must be a whole number of days or null")
    return dict(DEADLINES, **raw)


def _stamp(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def days_between(start, end):
    return max(0, (_stamp(end) - _stamp(start)).days)


def ages(previous, current):
    """Set first_seen and priority_since on current findings, carried from the previous report."""
    stamp = current["generated"]
    if not previous:
        for field in ("findings", "accepted"):
            for f in current.get(field, []):
                f["first_seen"] = f["priority_since"] = stamp
        return
    fallback = previous.get("generated", stamp)
    for group in tracking.groups(previous, current):
        before = [f for side, _, f, _ in group if side == "before"]
        for side, _, f, _ in group:
            if side != "after":
                continue
            if not before:
                f["first_seen"] = f["priority_since"] = stamp
                continue
            f["first_seen"] = min(b.get("first_seen") or fallback for b in before)
            same = [b for b in before if b.get("priority") == f["priority"]]
            f["priority_since"] = (min(b.get("priority_since") or b.get("first_seen") or fallback for b in same)
                                   if same else stamp)


def check_since(previous, current):
    """Carry the date each failing check entered its current state."""
    stamp = current["generated"]
    previous = previous or {}
    fallback = previous.get("generated", stamp)

    def carry(old, new):
        if old and old.get("state") == new.get("state") and old.get("priority") == new.get("priority"):
            new["since"] = old.get("since") or fallback
        else:
            new["since"] = stamp

    for name, observation in current.get("endpoints", {}).items():
        old = ((previous.get("endpoints") or {}).get(name) or {}).get("checks", {})
        for key, value in observation["checks"].items():
            carry(old.get(key), value)
    for name, value in current.get("exposure", {}).items():
        carry(((previous.get("exposure") or {}).get(name) or {}).get("check"), value["check"])
    old_surface = {(f["id"], f["target"]): f for f in (previous.get("surface") or {}).get("findings", [])}
    for f in (current.get("surface") or {}).get("findings", []):
        carry(old_surface.get((f["id"], f["target"])), f)


def deadlines(report, rules, when):
    """Set due dates and overdue days; add a notice once per urgent or high item that passes its deadline."""
    notices = []

    def evaluate(item, since, label, key):
        item.pop("overdue_days", None)
        item.pop("due", None)
        days = rules.get(item.get("priority"))
        if days is None or not since:
            return
        due = _stamp(since) + dt.timedelta(days=days)
        item["due"] = due.date().isoformat()
        late = (when - due).days
        if late > 0:
            item["overdue_days"] = late
            if item["priority"] in ALERT_LEVELS:
                notices.append(dict(key=f"overdue:{key}:{item['priority']}:{since}",
                                    text=f"{label} is {late} day(s) past its {days}-day {item['priority']} "
                                         f"deadline ({item['priority']} since {since[:10]})."))

    for f in report.get("findings", []):
        evaluate(f, f.get("priority_since"), f"{f['advisory']} in {packages.label(f['package'])} on {f['service']}",
                 f"finding:{f['service']}:{packages.base(f['package'])}:{f['advisory']}")
    for kind, service, key, value in notify.open_checks(report):
        evaluate(value, value.get("since"), f"{kind} {key} on {service}", f"{kind}:{service}:{key}")
    report["notices"] = report.get("notices", []) + notices


def resolved_ages(report):
    """Add days_open to change rows that record a fix."""
    for row in report.get("changes", []):
        if row["status"] in FIXED and row.get("first_seen"):
            row["days_open"] = days_between(row["first_seen"], report["generated"])


def metrics(report, rules):
    findings = report.get("findings", [])
    oldest = {}
    for f in findings:
        if f.get("first_seen"):
            age = days_between(f["first_seen"], report["generated"])
            oldest[f["priority"]] = max(oldest.get(f["priority"], 0), age)
    items = findings + [value for _, _, _, value in notify.open_checks(report)]
    overdue = Counter(i["priority"] for i in items if i.get("overdue_days"))
    fixed = [dict(service=r["service"], package=r["package"], advisory=r["advisory"], priority=r["priority"],
                  first_seen=r["first_seen"], days_open=r["days_open"])
             for r in report.get("changes", []) if "days_open" in r and not r.get("was_accepted")]
    return dict(open=dict(Counter(f["priority"] for f in findings)), overdue=dict(overdue), oldest_open_days=oldest,
                fixed_this_run=fixed, deadlines=rules)


def record_fixes(path, report):
    """Append this run's fixes to a JSON-lines ledger and return time-to-fix statistics."""
    path = Path(path)
    rows = [dict(row, fixed_at=report["generated"]) for row in report.get("metrics", {}).get("fixed_this_run", [])]
    if rows:
        with path.open("a") as handle:
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
    return time_to_fix(path, report["generated"])


def time_to_fix(path, when):
    path = Path(path)
    if not path.exists():
        return {}
    cutoff = _stamp(when) - dt.timedelta(days=HISTORY_DAYS)
    days = {}
    for line in path.read_text().splitlines():
        try:
            row = json.loads(line)
            if _stamp(row["fixed_at"]) >= cutoff:
                days.setdefault(row["priority"], []).append(int(row["days_open"]))
        except (ValueError, KeyError, TypeError):
            continue
    return {level: dict(fixed=len(values), median_days=median(values)) for level, values in days.items()}
