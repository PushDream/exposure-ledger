"""Compare service-level advisories while preserving affected package versions and coverage."""
from collections import defaultdict
import re

import packages
from scoring import LEVELS


def identity(key):
    p = packages.parse(key)
    if not p:
        return (key,)
    path = packages.unquote(p["path"])
    if p["type"] == "pypi":
        path = re.sub(r"[-_.]+", "-", path.lower())
    return (p["type"], path, tuple(sorted(p["qualifiers"].items())))


def groups(previous, current):
    """Join intersecting alias sets within the same service and package identity."""
    buckets = defaultdict(list)
    for side, report in (("before", previous), ("after", current)):
        fields = ("findings", "accepted", "pending_findings") if side == "before" else ("findings", "accepted")
        for field in fields:
            for f in report.get(field, []):
                ids = {i.upper() for i in [f["advisory"], *(f.get("ids") or [])]}
                buckets[(f["service"], identity(f["package"]))].append((side, field, f, ids))
    for rows in buckets.values():
        parents = {}

        def root(key):
            while parents.setdefault(key, key) != key:
                parents[key] = parents[parents[key]]
                key = parents[key]
            return key

        for _, _, _, ids in rows:
            representative = root(min(ids))
            for key in ids:
                parents[root(key)] = representative
        merged = defaultdict(list)
        for item in rows:
            merged[root(min(item[3]))].append(item)
        yield from merged.values()


def uncertain(finding, asset, report_gaps, prior):
    key = finding["package"]
    gaps = asset.get("lookup_gaps", [])
    if key in gaps or (key not in asset.get("packages", []) and any(identity(k) == identity(key) for k in gaps)):
        return True
    deployed = asset.get("deployment", {})
    if prior.get("environment") and (prior["environment"] != deployed.get("environment")
                                     or deployed.get("observed_at", "") < prior.get("observed_at", "")):
        return True
    return (not asset or bool(report_gaps) or deployed.get("state") == "unverified"
            or any("not covered" not in reason for reason in asset.get("unassessed", {}))
            or asset.get("sbom_state", "uncertain" if asset.get("gaps") else "ok") != "ok")


def compare(previous, current):
    changes, pending = [], []
    for group in groups(previous, current):
        service = group[0][2]["service"]
        asset = current["services"].get(service, {})
        deployed = asset.get("deployment", {})
        prior_binding = previous["services"].get(service, {}).get("deployment", {})
        observed = {f["package"] for side, _, f, _ in group if side == "after"}
        comparable = []
        for item in group:
            side, field, f, _ = item
            prior = f.get("last_deployment", prior_binding)
            if side == "before" and f["package"] not in observed and uncertain(f, asset, current["gaps"], prior):
                was_accepted = field == "accepted" or f.get("was_accepted", False)
                pending.append(dict(f, last_deployment=prior, was_accepted=was_accepted))
                if field != "pending_findings":
                    changes.append(dict(status="coverage uncertain", service=service, package=f["package"],
                                        advisory=f["advisory"], priority=f["priority"], was_accepted=was_accepted,
                                        previous_packages=[f["package"]], current_packages=[]))
            else:
                comparable.append(item)

        # An unchanged waiver on a sibling version cannot explain an open version's disappearance.
        def waived(field, f):
            return field == "accepted" or f.get("was_accepted", False)

        unchanged_waivers = set.intersection(*(
            {f["package"] for direction, field, f, _ in comparable if direction == side and waived(field, f)}
            for side in ("before", "after")))
        sides = {}
        for side in ("before", "after"):
            rows = [(field, f) for direction, field, f, _ in comparable
                    if direction == side and f["package"] not in unchanged_waivers]
            if rows:
                active = [f for field, f in rows if not waived(field, f)]
                choices = active or [f for _, f in rows]
                representative = min(choices, key=lambda f: (LEVELS.index(f["priority"]), f["package"], f["advisory"]))
                sides[side] = (representative, bool(active), sorted({f["package"] for _, f in rows}))
        if not sides:
            continue
        old, was_open, old_keys = sides.get("before", (None, False, []))
        new, is_open, new_keys = sides.get("after", (None, False, []))
        f = new or old
        if not old:
            status = "newly observed" if is_open else "accepted"
        elif not new:
            if unchanged_waivers:
                status = "no longer observed for version"
            else:
                status = "absent from deployed release" if deployed.get("state") == "matched" else "no longer observed"
        elif is_open != was_open:
            status = "acceptance ended" if is_open else "accepted"
        elif old_keys != new_keys and is_open:
            status = "still affected after version change"
        elif is_open and old["priority"] != new["priority"]:
            status = f"priority {old['priority']} -> {new['priority']}"
        else:
            continue
        changes.append(dict(status=status, service=service, package=f["package"], advisory=f["advisory"],
                            priority=f["priority"], previous_priority=old and old["priority"], summary=f.get("summary"),
                            fixed=f.get("fixed"), malicious=f.get("malicious", False), first_seen=f.get("first_seen"),
                            previous_packages=old_keys, current_packages=new_keys,
                            was_accepted=bool(old and not was_open), deployment_state=deployed.get("state", "untracked"),
                            running_release=deployed.get("running_release")))
    return sorted(changes, key=lambda r: (r["service"], r["package"], r["advisory"])), pending
