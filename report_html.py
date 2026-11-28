"""Render a self-contained, network-free triage view of an existing report."""
from base64 import b64encode
from datetime import datetime
from hashlib import sha256
from html import escape
from pathlib import Path
from string import Template

import notify
import endpoint
import packages
from scoring import LEVELS


SCRIPT = """
const controls = document.querySelector('.filters');
if (controls) {
  controls.hidden = false;
  const search = document.querySelector('#search');
  const priority = document.querySelector('#priority');
  const rows = Array.from(document.querySelectorAll('.finding'));
  function filter() {
    const term = search.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {
      row.hidden = !(row.textContent.toLowerCase().includes(term) &&
                     (!priority.value || row.dataset.priority === priority.value));
      if (!row.hidden) visible++;
    }
    document.querySelector('#count').textContent = visible + ' of ' + rows.length + ' shown';
    document.querySelector('#empty').hidden = visible !== 0;
  }
  search.addEventListener('input', filter);
  priority.addEventListener('change', filter);
  filter();
}
"""


def h(value):
    return escape(str(value))


def finding(priority, title, service, owner, fields, inconclusive=False):
    tone = priority if priority in LEVELS else "review"
    details = "".join(f"<p><b>{h(label)}</b> {h(value)}</p>" for label, value in fields if value)
    badge = "Inconclusive" if inconclusive else priority.title()
    return (f'<details class="finding" data-priority="{h(tone)}"><summary><span class="badge {"" if inconclusive else h(tone)}">'
            f'{h(badge)}</span> <strong>{h(title)}</strong><small>{h(service)} · {h(owner)}</small>'
            f'</summary><div class="body">{details}</div></details>')


def render(report, technical):
    services = report.get("services", {})
    rows = []
    for f in report.get("findings", []):
        service = f["service"]
        fields = [("Package", packages.label(f["package"])), ("Advisory", f["advisory"]),
                  ("Why this priority?", f.get("reason")), ("Known exploited", ", ".join(f.get("kev") or [])),
                  ("Dependency path", " → ".join(f.get("dependency_path") or [])),
                  ("Remediation", "Remove this package version and rebuild." if f.get("malicious") else
                   " ".join(f.get("actions") or [])), ("Deadline", f.get("due")),
                  ("Overdue", f"{f['overdue_days']} days" if f.get("overdue_days") else None)]
        rows.append((f["priority"], finding(f["priority"], f.get("summary") or f["advisory"], service,
                                            services.get(service, {}).get("owner", "Owner unspecified"), fields)))
    for kind, name, key, check in notify.open_checks(report):
        fields = [("Check", key), ("Action", check.get("action")), ("Evidence", check.get("detail"))]
        inconclusive = check.get("state") == "unknown"
        if inconclusive:
            fields.insert(1, ("Follow-up priority", check["priority"].title()))
        rows.append((check["priority"], finding(check["priority"], check.get("detail") or key, name,
                                                services.get(name, {}).get("owner", kind.title()), fields, inconclusive)))
    rows.sort(key=lambda r: LEVELS.index(r[0]) if r[0] in LEVELS else len(LEVELS))
    gaps = list(report.get("gaps") or []) + list((report.get("surface") or {}).get("gaps") or [])
    gaps.extend(f"{name}: {gap}" for name, asset in services.items() for gap in asset.get("gaps", []))
    for name, observation in report.get("endpoints", {}).items():
        gaps.extend(f"{name}: {key} — {c['detail']}" for key, c in observation["checks"].items() if c["state"] == "unknown")
    gaps.extend(f"{name}: {e['check']['detail']}" for name, e in report.get("exposure", {}).items()
                if e["check"]["state"] == "unknown")
    if report.get("pending_findings"):
        gaps.append(f"{len(report['pending_findings'])} previous finding(s) await verification.")
    if report.get("carried_forward"):
        gaps.append(f"Findings carried forward from {report['carried_forward']}.")
    coverage = ""
    if gaps:
        items = "".join(f"<li>{h(g)}</li>" for g in dict.fromkeys(gaps))
        coverage = f'<section class="warn"><h2>Evidence is incomplete</h2><ul>{items}</ul></section>'
    reviews = [f"<li>{h(name)} — {h(obs['page_review'])}</li>"
               for name, obs in report.get("endpoints", {}).items() if "page_review" in obs]
    if reviews:
        coverage += ('<section><h2>Website checks</h2><ul>' + "".join(reviews)
                     + '</ul><p>' + h(endpoint.PAGE_SCOPE) + '</p></section>')
    actions = []
    for plan in report.get("fix_plan", []):
        package = packages.label(plan["package"])
        if plan.get("remove"):
            title = f"Remove {package}"
        elif plan.get("target"):
            title = f"Upgrade {package} to {plan['target']}"
        elif plan.get("issue"):
            title = f"Review {package} — {plan['issue']}"
        else:
            continue
        actions.append(f'<div class="action"><strong>{h(title)}</strong><p class="hint">'
                       f'{h(", ".join(plan.get("services", [])))}</p></div>')
    plan_html = ('<section><h2 class="sectionhead">Fix plan</h2><div class="panel">' + "".join(actions) +
                 '</div></section>') if actions else ""
    dependency_count = len(report.get("findings", []))
    dependency_stat = (dependency_count, "Dependency findings")
    if report.get("source") == "Endpoint checks only" and not dependency_count:
        dependency_stat = ("Not assessed", "Dependencies")
    elif not dependency_count and any(asset.get("lookup_gaps") for asset in services.values()):
        dependency_stat = ("Incomplete", "Dependency lookup")
    counts = [(len(services), "Services"), dependency_stat,
              (len(rows) - dependency_count, "Open checks")]
    stats = "".join(f'<div class="stat"><strong>{v}</strong><span>{label}</span></div>' for v, label in counts)
    options = "".join(f'<option value="{level}">{level.title()}</option>' for level in LEVELS if any(p == level for p, _ in rows))
    controls = ('<div class="filters" hidden><div class="field"><label for="search">Search findings</label><input type="search" id="search"'
                ' placeholder="Service, package, or advisory"></div><div class="field"><label for="priority">Follow-up priority</label><select id="priority">'
                '<option value="">All priorities</option>' + options + '</select></div></div>') if rows else ""
    stamp = report.get("generated", "")
    try:
        stamp = datetime.fromisoformat(stamp.replace("Z", "+00:00")).strftime("%d %b %Y · %H:%M %Z")
    except ValueError:
        pass
    template = Template(Path(__file__).with_name("report_template.html").read_text(encoding="utf-8"))
    return template.substitute(source=h(report.get("source", "Saved report")), generated=h(stamp), stats=stats,
                               coverage=coverage, plan=plan_html, filters=controls, rows="".join(r for _, r in rows),
                               empty_hidden="hidden" if rows else "",
                               empty_text="No matches. Try another search or priority." if rows else
                               "No open findings or checks were recorded in this report.",
                               technical=h(technical), script=SCRIPT,
                               script_hash=b64encode(sha256(SCRIPT.encode()).digest()).decode())
