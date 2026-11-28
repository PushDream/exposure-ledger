"""Evidence-based exposure triage for deployed services."""
from collections import Counter, deque
from copy import deepcopy
from functools import partial
import argparse
import concurrent.futures
import contextlib
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import acceptance
import deployment
import tracking
import dns_inventory
import endpoint
import exposure
import notify
import packages
import onboarding
import report_html
import sarif
import sbomgen
import scoring
import surface
import timeline

OSV = "https://api.osv.dev/v1/query"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss?cve={}"
SOURCE = "OSV, CISA KEV and FIRST EPSS"
LEVELS = scoring.LEVELS
REPORT = "exposure-report/2"
REPORT_FORMATS = {"exposure-report/1", REPORT}
EVIDENCE_FORMATS = {"exposure-evidence/1", "exposure-evidence/2"}
EPSS_BATCH = 50
SYNC_FAILED = "Advisory sync incomplete"


def now():
    return dt.datetime.now(dt.timezone.utc)


def read(path):
    return json.loads(Path(path).read_bytes())


@contextlib.contextmanager
def atomic_output(path):
    path = Path(path)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            yield f
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def save(path, data):
    with atomic_output(path) as f:
        json.dump(data, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")


def browser_report(report):
    with contextlib.redirect_stdout(io.StringIO()) as text:
        display(report, show_all=True)
    return report_html.render(report, text.getvalue())


def write_html(path, report):
    document = browser_report(report)
    with atomic_output(path) as f:
        f.write(document)
    print(f"Open the browser report: {path.resolve()}")


def age_warning(value, days, label):
    if not value:
        return f"{label} timestamp missing"
    stamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError(f"{label} timestamp needs a timezone")
    age = now() - stamp
    if age < -dt.timedelta(minutes=5) or age > dt.timedelta(days=days):
        return f"{label} outside freshness window ({value})"


def dependency_paths(bom, components):
    root = bom.get("metadata", {}).get("component", {}).get("bom-ref")
    if not root:
        return {}
    edges = {edge["ref"]: edge.get("dependsOn", []) for edge in bom.get("dependencies", [])}
    parents = {root: None}
    queue = deque([root])
    while queue:
        ref = queue.popleft()
        for child in edges.get(ref, []):
            if child not in parents:
                parents[child] = ref
                queue.append(child)
    paths = {}
    for ref in parents:
        purl = components.get(ref)
        if not purl or purl in paths:
            continue
        path = []
        node = ref
        while node is not None:
            path.append(components.get(node) or node)
            node = parents[node]
        paths[purl] = path[::-1]
    return paths


def read_bom(raw):
    bom = json.loads(raw)
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("SBOM must be a CycloneDX JSON inventory")
    meta = bom.get("metadata", {})
    root = meta.get("component") or {}
    pending = [(c, False) for c in bom.get("components", [])] + ([(root, True)] if root else [])
    keys, refs, bom_refs, purl_keys, unassessed = set(), {}, {}, {}, {}
    while pending:
        component, is_root = pending.pop()
        pending.extend((c, False) for c in component.get("components", []))
        purl = component.get("purl") or ""
        if component.get("bom-ref"):
            refs[component["bom-ref"]] = purl or component.get("name") or component["bom-ref"]
        key, reason = packages.key_for(component)
        if key:
            keys.add(key)
            purl_keys[purl] = key
            if component.get("bom-ref"):
                bom_refs.setdefault(key, []).append(component["bom-ref"])
        elif reason and not is_root:  # the SBOM's own subject is not a dependency
            unassessed.setdefault(reason, []).append(component.get("name") or purl or "(unnamed)")
    # A Wolfi origin package that is installed covers what its subpackages would be looked up for.
    merged = {k: origin for k in keys if (origin := packages.origin_key(k)) != k and origin in keys}
    keys -= set(merged)
    purl_keys = {purl: merged.get(key, key) for purl, key in purl_keys.items()}
    for key, origin in merged.items():
        bom_refs.setdefault(origin, []).extend(bom_refs.pop(key, []))
    by_purl = dependency_paths(bom, refs)
    paths = {}
    for purl, key in purl_keys.items():
        path = by_purl.get(purl)
        if path and (key not in paths or len(path) < len(paths[key])):
            paths[key] = path
    gaps = []
    for reason, names in sorted(unassessed.items(), key=lambda item: (-len(set(item[1])), item[0])):
        unique = sorted(set(names))
        gaps.append(f"{len(unique)} component(s) not assessed, {reason} (e.g. {', '.join(unique[:3])})")
    incomplete = any(c.get("aggregate") != "complete" for c in bom.get("compositions", []))
    if incomplete:
        gaps.append("SBOM declares incomplete or unknown composition")
    if not keys:
        gaps.append("no supported versioned packages")
    stale = age_warning(meta.get("timestamp"), 30, "SBOM")
    if stale:
        gaps.append(stale)
    return dict(packages=sorted(keys), dependency_paths=paths, bom_refs={k: sorted(v) for k, v in bom_refs.items()},
                sbom_sha256=hashlib.sha256(raw).hexdigest(), sbom_serial=bom.get("serialNumber"),
                sbom_version=bom.get("version"), sbom_state="stale" if stale else "incomplete" if incomplete or not keys else "ok", gaps=gaps,
                unassessed={reason: sorted(set(names)) for reason, names in unassessed.items()}, lookup_gaps=[])


def endpoint_only(owner, exposure_label, url):
    return dict(owner=owner, exposure=exposure_label, url=url, packages=[], dependency_paths={}, bom_refs={},
                sbom_sha256=None, sbom_state="missing", gaps=["SBOM not provided"], unassessed={}, lookup_gaps=[])


def inventory(path, sbom_errors=None):
    data = read(path)
    services = data.get("services")
    if not isinstance(services, list):
        raise ValueError("inventory needs a services list")
    assets = {}
    for service in services:
        name, owner, exposure_label = (service[k] for k in ("name", "owner", "exposure"))
        if not name.strip() or not owner.strip() or name in assets:
            raise ValueError("each service needs a unique name and an owner")
        if exposure_label not in {"public", "private", "unknown"}:
            raise ValueError(f"{name} has invalid exposure")
        url = endpoint.endpoint_url(service["url"]) if "url" in service else None
        location = sbomgen.location(path, service)
        if location is None:
            if not url:
                raise ValueError(f"{name} needs an endpoint URL, an SBOM or a source")
            assets[name] = endpoint_only(owner, exposure_label, url)
            continue
        if not location.exists() and (service.get("source") or service.get("image")):
            error = (sbom_errors or {}).get(name)
            raise ValueError(f"{name}: SBOM generation failed: {error}" if error else
                             f"{name} has no SBOM yet; run: ledger.py sbom {path}")
        asset = read_bom(location.read_bytes())
        asset.update(owner=owner, exposure=exposure_label)
        if (sbom_errors or {}).get(name):
            asset["gaps"].append(f"SBOM refresh failed, using the previous SBOM: {sbom_errors[name]}")
            asset["sbom_state"] = "refresh failed"
        if url:
            asset["url"] = url
        assets[name] = asset
    if not assets:
        raise ValueError("inventory is empty")
    for service in services:
        asset = assets[service["name"]]
        asset["deployment"] = deployment.verify(Path(path).parent, service, asset["sbom_sha256"], now())
        if asset["deployment"]["state"] == "unverified":
            asset["gaps"].append("Deployment unverified: " + asset["deployment"]["reason"])
    return assets


def fetch(url, payload=None, headers=None):
    body = None if payload is None else json.dumps(payload).encode()
    request = Request(url, data=body, headers={"Content-Type": "application/json",
                                               "User-Agent": "ExposureLedger/2", **(headers or {})})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=35) as response:
                return json.load(response)
        except HTTPError as err:
            err.close()
            if err.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise
        except (TimeoutError, URLError):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


MALWARE_CWE = "CWE-506"  # Embedded Malicious Code, used by GitHub's malware advisories


def is_malicious(vuln):
    ids = [vuln.get("id") or "", *(vuln.get("aliases") or [])]
    cwes = (vuln.get("database_specific") or {}).get("cwe_ids") or []
    return any(str(i).upper().startswith("MAL-") for i in ids) or MALWARE_CWE in cwes


def fetch_text(url):
    request = Request(url, headers={"User-Agent": "ExposureLedger/2"})
    with urlopen(request, timeout=15) as response:
        return response.read(65536).decode("utf-8", "replace")


def surface_settings(data, zones=(), addresses=()):
    raw = (data or {}).get("surface") or {}
    if not isinstance(raw, dict):
        raise ValueError('inventory "surface" must be an object with zones and addresses')
    zones = [*raw.get("zones", []), *(zones or [])]
    addresses = [*raw.get("addresses", []), *(addresses or [])]
    if not zones and not addresses:
        raise ValueError('surface needs a zone or an address: add "surface" to the inventory or pass --zone/--address')
    limit = raw.get("max_names", surface.MAX_NAMES)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("surface max_names must be a positive whole number")
    return dict(zones=sorted(set(zones)), addresses=list(dict.fromkeys(addresses)), max_names=limit)


def trim(vuln, key):
    """Keep what ranking, fixing and reporting need from one OSV record."""
    record = {k: vuln.get(k) for k in ("id", "summary", "aliases")}
    if not record["summary"] and isinstance(vuln.get("details"), str) and vuln["details"].strip():
        first = vuln["details"].strip().splitlines()[0].removeprefix("Issue summary:").strip()
        record["summary"] = first if len(first) <= 140 else first[:137].rsplit(" ", 1)[0] + "…"
    affected = packages.matching_affected(vuln.get("affected") or [], key)
    urgency = next(((a.get("ecosystem_specific") or {}).get("urgency") for a in affected
                    if isinstance((a.get("ecosystem_specific") or {}).get("urgency"), str)), None)
    if urgency:
        record["distro_urgency"] = urgency
    severity = vuln.get("severity") or next((a["severity"] for a in affected if a.get("severity")), None)
    if severity:
        record["severity"] = severity
    if vuln.get("upstream"):
        record["upstream"] = vuln["upstream"]
    label = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(label, str):
        record["database_severity"] = label
    elif packages.version_scheme(key) == "rpm":  # Rocky and Alma carry Red Hat's rating in the title
        rated = re.match(r"(Critical|Important|Moderate|Low): ", record.get("summary") or "")
        if rated:
            record["database_severity"] = rated[1].lower()
    if is_malicious(vuln):
        record["malicious"] = True
    # Keep package-specific boundaries for offline evaluation of a combined upgrade.
    record["affected"] = [{k: a[k] for k in ("ranges", "versions") if k in a} for a in affected]
    record["fixed"] = scoring.fixed_version(affected, packages.version(key), packages.version_scheme(key))
    return record


def lookup(key):
    query = packages.osv_query(key)
    rows = {}
    tokens = set()
    while True:
        page = fetch(OSV, query)
        for vuln in page.get("vulns", []):
            if not vuln.get("withdrawn") and packages.applies(vuln, key):
                rows[vuln["id"]] = trim(vuln, key)
        token = page.get("next_page_token")
        if not token:
            return list(rows.values())
        if token in tokens:
            raise ValueError("OSV returned a repeated page token")
        tokens.add(token)
        query["page_token"] = token


def epss_scores(cve_ids):
    scores = {}
    for start in range(0, len(cve_ids), EPSS_BATCH):
        page = fetch(EPSS.format(",".join(cve_ids[start:start + EPSS_BATCH])))
        for row in page.get("data", []):
            scores[row["cve"].upper()] = dict(score=float(row["epss"]), percentile=float(row["percentile"]),
                                              date=row.get("date"))
    return scores


def refresh(assets):
    catalog = fetch(KEV)
    kev = {v["cveID"].upper(): dict(action=v.get("requiredAction"), ransomware=v.get("knownRansomwareCampaignUse"),
                                    added=v.get("dateAdded")) for v in catalog["vulnerabilities"]}
    keys = sorted({p for a in assets.values() for p in a["packages"]})
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        matches = dict(zip(keys, pool.map(lookup, keys)))
    cve_ids = sorted({c for records in matches.values() for r in records for c in scoring.cves(r)})
    gaps, scores = [], {}
    try:
        scores = epss_scores(cve_ids)
    except (OSError, ValueError, KeyError, TypeError) as err:
        gaps.append(f"EPSS scores unavailable, ranking used severity only: {err}")
    dates = sorted({s["date"] for s in scores.values() if s.get("date")})
    return dict(format="exposure-evidence/2", source=SOURCE, fetched=now().isoformat(),
                kev_published=catalog["dateReleased"], kev=kev, epss=scores, epss_date=dates[-1] if dates else None,
                gaps=gaps, packages=matches)


def make_finding(service, asset, key, records, ids, related, kev, epss, public, candidates):
    display = {}
    for record in records:
        for value in [record["id"], *(record.get("aliases") or []), *(record.get("upstream") or [])]:
            display.setdefault(value.upper(), value)
    for value in ids:
        display.setdefault(value, value)
    osv_ids = sorted(r["id"] for r in records)
    cve_ids = sorted(i for i in ids if scoring.CVE.fullmatch(i))
    ghsa = [i for i in osv_ids if i.upper().startswith("GHSA-")]
    primary = cve_ids[0] if cve_ids else (ghsa or osv_ids)[0]
    sev, cvss, vector = max((scoring.severity(r) for r in records),
                            key=lambda s: (scoring.SEVERITY_RANK[s[0]], s[1] or 0))
    exploited = sorted(i for i in ids if i in kev)
    known = [epss[c] for c in cve_ids if c in epss]
    likely = max(known, key=lambda e: e["score"]) if known else None
    scheme = packages.version_scheme(key)
    verified = [target for target in candidates
                if all(scoring.clears_record(r, target, scheme) for r in records)]
    fixed = verified[0] if verified else None
    if all("affected" not in r for r in records):
        fixed = scoring.highest([r.get("fixed") for r in records], scheme)
    unimportant = any(r.get("distro_urgency") == "unimportant" for r in records)
    malicious = any(r.get("malicious") for r in records)
    priority, reason = scoring.rank(sev, public, likely and likely["score"], bool(exploited), cvss, unimportant,
                                    malicious)
    return dict(service=service, package=key, advisory=display.get(primary, primary),
                ids=sorted(display[i] for i in ids), osv_ids=osv_ids, related=sorted(related),
                summary=next((r.get("summary") for r in records if r.get("summary")), primary),
                severity=sev, cvss=cvss, cvss_vector=vector, epss=likely, kev=exploited,
                actions=sorted({kev[i]["action"] for i in exploited if kev[i].get("action")}),
                ransomware=any(kev[i].get("ransomware") == "Known" for i in exploited),
                fixed=fixed, verified_fixes=verified, priority=priority, reason=reason, malicious=malicious,
                dependency_path=asset["dependency_paths"].get(key))


def analyze(assets, evidence, effective=None):
    if evidence["format"] not in EVIDENCE_FORMATS:
        raise ValueError("unsupported evidence file")
    warnings = [msg for key, days in (("fetched", 7), ("kev_published", 30))
                if (msg := age_warning(evidence[key], days, key))]
    warnings += evidence.get("gaps", [])
    kev = {k.upper(): v if isinstance(v, dict) else dict(action=v) for k, v in evidence["kev"].items()}
    epss = {k.upper(): v for k, v in (evidence.get("epss") or {}).items()}
    findings = []
    for name, asset in assets.items():
        public = (effective or {}).get(name, asset["exposure"]) == "public"
        asset["lookup_gaps"] = []
        for key in asset["packages"]:
            if key not in evidence["packages"]:
                asset["gaps"].append(f"missing advisory lookup: {packages.label(key)}")
                asset["lookup_gaps"].append(key)
                continue
            advisories = evidence["packages"][key]
            candidates = scoring.upgrade_candidates(advisories, packages.version(key), packages.version_scheme(key))
            for records, ids, related in scoring.group(advisories):
                findings.append(make_finding(name, asset, key, records, ids, related, kev, epss, public, candidates))
    findings.sort(key=lambda f: (LEVELS.index(f["priority"]), -scoring.SEVERITY_RANK[f["severity"]],
                                 -((f["epss"] or {}).get("score") or 0), f["package"], f["advisory"], f["service"]))
    return dict(format=REPORT, generated=now().isoformat(), source=evidence["source"],
                fetched=evidence["fetched"], kev_published=evidence["kev_published"],
                epss_date=evidence.get("epss_date"), gaps=warnings, services=assets, findings=findings)


def fix_plan(findings):
    """One upgrade per package, ordered by the most serious finding it clears."""
    by_package = {}
    for finding in findings:
        by_package.setdefault(finding["package"], []).append(finding)
    plan = []
    for key, items in by_package.items():
        fixable = [f for f in items if f.get("verified_fixes") or f.get("fixed")]
        options = [set(f.get("verified_fixes", [])) for f in fixable]
        ordered = fixable[0].get("verified_fixes", []) if fixable else []
        target = next((v for v in ordered if all(v in versions for versions in options)), None)
        cleared = fixable if target else []
        issue = None if target or not fixable else "No common upgrade verified by the saved advisory ranges"
        cleared_ids = {f["advisory"] for f in cleared}
        remove = any(f.get("malicious") for f in items)
        if remove:
            target, issue = None, None
        plan.append(dict(package=key, target=target, issue=issue, remove=remove,
                         advisories=len(cleared_ids),
                         unfixed=len({f["advisory"] for f in items if f["advisory"] not in cleared_ids}),
                         priorities=dict(Counter(f["priority"] for f in cleared)),
                         services=sorted({f["service"] for f in items}),
                         top=min((f["priority"] for f in items), key=LEVELS.index)))
    plan.sort(key=lambda p: (not p["remove"], p["target"] is None, LEVELS.index(p["top"]), -p["advisories"],
                             p["package"]))
    return plan


def _family(source):
    source = (source or "").lower()
    if source.startswith(("endpoint", "surface")):
        return "endpoint"  # partial reports compare with any evidence source
    return "osv" if source.startswith("osv") else source


def changes(previous, report):
    if previous.get("format") not in REPORT_FORMATS or report["format"] not in REPORT_FORMATS:
        raise ValueError("baseline needs a supported report format")
    before_family, after_family = _family(previous["source"]), _family(report["source"])
    if before_family != after_family and "endpoint" not in (before_family, after_family):
        raise ValueError("baseline needs the same report format and evidence source")

    rows, pending = tracking.compare(previous, report)
    report["pending_findings"] = pending
    return rows


def blocking(report):
    """Priorities that count for --fail-on: open findings and checks that are not accepted."""
    found = {f["priority"] for f in report.get("findings", [])}
    found.update(f["priority"] for f in report.get("pending_findings", []) if not f.get("was_accepted"))
    for obs in report.get("endpoints", {}).values():
        found |= {c["priority"] for c in obs["checks"].values() if not c.get("accepted")}
    for value in report.get("exposure", {}).values():
        if not value["check"].get("accepted"):
            found.add(value["check"]["priority"])
    if any(a.get("deployment", {}).get("state") == "unverified" for a in report.get("services", {}).values()):
        found.add("high")
    found.update(f["priority"] for f in (report.get("surface") or {}).get("findings", []) if not f.get("accepted"))
    return found - {None}


def finish(report, baseline, entries, rules):
    """Decisions, ages, deadlines, fix plan, comparisons and metrics, in that order."""
    acceptance.apply(report, entries)
    timeline.ages(baseline, report)
    timeline.check_since(baseline, report)
    timeline.deadlines(report, rules, now())
    report["fix_plan"] = fix_plan(report["findings"])
    if baseline is not None:
        if report["source"] != "Surface only":
            report["changes"] = changes(baseline, report)
        if "endpoints" in report:
            report["endpoint_changes"] = endpoint.compare(baseline.get("endpoints", {}), report["endpoints"])
        if report.get("exposure") or baseline.get("exposure"):
            report["exposure_changes"] = exposure.compare(baseline.get("exposure", {}), report.get("exposure", {}))
        if "surface" in report:
            report["surface_changes"] = surface.compare(baseline.get("surface"), report["surface"])
    timeline.resolved_ages(report)
    report["metrics"] = timeline.metrics(report, rules)
    return report


def surface_run(inventory_path, data, settings, baseline=None):
    """A report with only the attack-surface section (no SBOMs needed)."""
    entries = acceptance.load(inventory_path, data) if inventory_path else []
    report = dict(format=REPORT, source="Surface only", generated=now().isoformat(), fetched=None,
                  kev_published=None, epss_date=None, gaps=[], services={}, findings=[])
    report["surface"] = surface.collect(settings["zones"], settings["addresses"], data.get("services", []), fetch,
                                        fetch_text, settings["max_names"])
    return finish(report, baseline, entries, timeline.policy(data))


def run(inventory_path=None, url=None, evidence=None, sync=False, probe=False, vantage="unspecified",
        baseline=None, endpoints=True, sbom_errors=None, surface_config=None, raw_sbom=None, inspect_page=False):
    """Build one report. Returns (report, sync error or None)."""
    data = read(inventory_path) if inventory_path else {}
    rules = timeline.policy(data)
    if inventory_path:
        assets = inventory(inventory_path, sbom_errors)
        entries = acceptance.load(inventory_path, data)
    else:
        url = endpoint.endpoint_url(url)
        asset = endpoint_only("unspecified", "unknown", url)
        if raw_sbom is not None:
            try:
                asset.update(read_bom(raw_sbom))
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as err:
                raise ValueError("Choose a valid CycloneDX JSON bill of materials. " + str(err)) from err
            asset["deployment"] = {"state": "untracked"}
        assets = {url: asset}
        entries = []
    sync_error = None
    if evidence is None and sync and any(a["packages"] for a in assets.values()):
        try:
            evidence = refresh(assets)
        except (OSError, ValueError, KeyError, TypeError) as err:
            sync_error = f"{SYNC_FAILED}: {err}"
    observations, probes, verdicts = {}, {}, {}
    if endpoints:
        urls = sorted({a["url"] for a in assets.values() if a.get("url")})
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            observe = partial(endpoint.observe, inspect_page=True) if inspect_page else endpoint.observe
            observations = dict(zip(urls, pool.map(observe, urls)))
            if probe:
                probes = dict(zip(urls, pool.map(lambda u: exposure.probe(u, fetch), urls)))
        for observation in observations.values():
            observation["vantage"] = vantage
        if probe or vantage == "external":
            for name, asset in assets.items():
                if asset.get("url"):
                    verdicts[name] = exposure.assess(asset["exposure"], probes.get(asset["url"]),
                                                     observations[asset["url"]])
                elif probe:
                    verdicts[name] = exposure.unverified(asset["exposure"])
    effective = {name: v["effective"] for name, v in verdicts.items()}
    if evidence is None:
        report = dict(format=REPORT, source="Endpoint checks only", generated=now().isoformat(), fetched=None,
                      kev_published=None, epss_date=None, gaps=[], services=assets, findings=[])
    else:
        report = analyze(assets, evidence, effective)
    if sync_error:
        report["source"] = SOURCE
        report["gaps"].append(sync_error)
        report["notices"] = [dict(key="sync-failed", text=f"{sync_error}. Findings were not refreshed.")]
        for asset in assets.values():
            if asset["packages"]:
                asset["gaps"].append("Advisory lookup unavailable for this run")
                asset["lookup_gaps"] = list(asset["packages"])
    if endpoints:
        report["endpoints"] = {name: deepcopy(observations[a["url"]]) for name, a in assets.items() if a.get("url")}
    if verdicts:
        report["exposure"] = verdicts
    for name, asset in assets.items():
        binding = asset.get("deployment", {})
        if binding.get("state") == "unverified":
            reason = binding["reason"]
            report.setdefault("notices", []).append(dict(key=f"deployment:{name}:{reason}",
                                                        text=f"{name}: deployment unverified. {reason}"))
    if surface_config is not None:
        services = data.get("services", []) if inventory_path else [{"name": url, "url": url}]
        report["surface"] = surface.collect(surface_config["zones"], surface_config["addresses"], services, fetch,
                                            fetch_text, surface_config["max_names"])
    return finish(report, baseline, entries, rules), sync_error


# Display

def short(element):
    p = packages.parse(element)
    if not p:
        return element
    name = packages.unquote(p["name"])
    return f"{name}@{packages.unquote(p['version'])}" if p["version"] and len(p["version"]) < 40 else name


def _age(item, generated):
    """'open 12 days, high since 2026-11-20, due 2026-12-20, OVERDUE by 3 days' or ''."""
    parts = []
    if item.get("first_seen") and generated:
        parts.append(f"open {timeline.days_between(item['first_seen'], generated)} day(s) since {item['first_seen'][:10]}")
    elif item.get("since") and generated:
        parts.append(f"since {item['since'][:10]}")
    if item.get("priority_since") and item.get("priority_since") != item.get("first_seen"):
        parts.append(f"{item['priority']} since {item['priority_since'][:10]}")
    if item.get("due"):
        parts.append(f"due {item['due']}")
    if item.get("overdue_days"):
        parts.append(f"OVERDUE by {item['overdue_days']} day(s)")
    return ", ".join(parts)


def _finding_detail(f, generated=None):
    print(f"  {f['priority'].upper():7} {f['service']}  {packages.label(f['package'])}  {f['advisory']}")
    if f.get("summary") and f["summary"] != f["advisory"]:
        print(f"          {f['summary']}")
    if f.get("reason"):
        print(f"          Why: {f['reason']}")
    others = [i for i in f.get("ids") or [] if i != f["advisory"]]
    if others:
        print(f"          Also: {', '.join(others)}")
    if f.get("kev"):
        ransomware = " Used in ransomware campaigns." if f.get("ransomware") else ""
        print(f"          Known exploited: {', '.join(f['kev'])}.{ransomware} {' '.join(f['actions'])}")
    if f.get("malicious"):
        print("          Action: remove this package version, rebuild, and rotate credentials the build or "
              "service could reach")
    elif "fixed" in f:
        print(f"          Reported fix: {f['fixed']}" if f["fixed"] else "          Fix: no verified upgrade in this evidence")
    if f.get("related"):
        print(f"          Fixed together in: {', '.join(f['related'])}")
    if f.get("dependency_path"):
        print("          Path: " + " -> ".join(map(short, f["dependency_path"])))
    for key in ("acceptance_expired", "acceptance_void"):
        if f.get(key):
            print(f"          Acceptance: {key.removeprefix('acceptance_')} ({f[key]})")
    if _age(f, generated):
        print(f"          Age: {_age(f, generated)}")


def display(report, show_all=False):
    print("Report generated:", report["generated"])
    evidence = [report["source"], report.get("fetched") or ""]
    if report.get("epss_date"):
        evidence.append(f"EPSS {report['epss_date']}")
    print("Evidence:", " ".join(e for e in evidence if e))
    for msg in report["gaps"]:
        print(f"  COVERAGE  {msg}")
    for name, asset in report["services"].items():
        print(f"{name} ({asset['exposure']}, owner {asset['owner']}) | {len(asset['packages'])} package(s)")
        binding = asset.get("deployment", {})
        if binding.get("environment"):
            print(f"  Deployment ({binding['environment']}): {binding['state']}"
                  f" | build {binding.get('build_release', '?')} | running {binding.get('running_release', '?')}")
        for gap in asset["gaps"]:
            print(f"  COVERAGE  {gap}")
    if report.get("pending_findings"):
        print(f"{len(report['pending_findings'])} previous finding(s) awaiting verification.")
    findings = report["findings"]
    tally = Counter(f["priority"] for f in findings)
    accepted = report.get("accepted", [])
    if report["source"] == "Endpoint checks only" and not findings:
        print("\nDependencies were not assessed in this run.")
    elif report["source"] != "Surface only":
        print(f"\n{len(findings)} open finding(s): " + " · ".join(f"{level} {tally.get(level, 0)}" for level in LEVELS)
              + (f" · accepted {len(accepted)}" if accepted else ""))
    compact, hidden = [], 0
    for f in findings:
        if show_all or f["priority"] in ("urgent", "high"):
            _finding_detail(f, report.get("generated"))
        elif f["priority"] == "review" and len(compact) < 20:
            compact.append(f)
        else:
            hidden += 1
    for f in compact:
        fix = f" -> {f['fixed']}" if f.get("fixed") else ""
        summary = f.get("summary") if f.get("summary") != f["advisory"] else ""
        late = f" [overdue {f['overdue_days']}d]" if f.get("overdue_days") else ""
        print(f"  REVIEW  {f['service']}  {packages.label(f['package'])}{fix}  {f['advisory']}{late}  {summary or ''}")
    if hidden:
        print(f"  … {hidden} more lower-priority finding(s); `ledger.py show REPORT --all` lists every one")
    shared = {}
    for finding in findings:
        shared.setdefault(finding["package"], set()).add(finding["service"])
    for package, services in sorted(shared.items()):
        if len(services) > 1:
            print(f"  Shared dependency: {packages.label(package)} affects {', '.join(sorted(services))}")
    plan = [p for p in report.get("fix_plan", []) if p.get("target") or p.get("remove")]
    if plan:
        print("\nFix plan")
        for number, p in enumerate(plan[:10], 1):
            if p.get("remove"):
                print(f"  {number}. REMOVE {packages.label(p['package'])}: malicious package in "
                      f"{', '.join(p['services'])}")
                continue
            levels = ", ".join(f"{level} {p['priorities'][level]}" for level in LEVELS if p["priorities"].get(level))
            rest = f"; {p['unfixed']} without a verified fix" if p["unfixed"] else ""
            print(f"  {number}. {packages.label(p['package'])} -> {p['target']}: clears {p['advisories']} "
                  f"advisory(ies) ({levels}) in {', '.join(p['services'])}{rest}")
        if len(plan) > 10:
            print(f"  … {len(plan) - 10} more upgrade(s) in the saved report")
    for p in report.get("fix_plan", []):
        if p.get("issue"):
            print(f"  {packages.label(p['package'])}: {p['issue']}")
    if accepted:
        print("\nAccepted risks")
        for f in accepted:
            entry = f["acceptance"]
            print(f"  {f['service']}  {packages.label(f['package'])}  {f['advisory']}: {entry['status']} by "
                  f"{entry['by']} until {entry['expires']} ({entry['reason']})")
    for name, obs in report.get("endpoints", {}).items():
        vantage = f" from {obs['vantage']} vantage" if obs.get("vantage", "unspecified") != "unspecified" else ""
        print(f"\n{name}  {obs['url']}  observed {obs['observed']}{vantage}")
        if "page_review" in obs:
            print(f"  Page review  {obs['page_review']} {endpoint.PAGE_SCOPE}")
        for key, value in obs["checks"].items():
            mark = f" (accepted by {value['accepted']['by']} until {value['accepted']['expires']})" \
                if value.get("accepted") else ""
            when = f" ({_age(value, report.get('generated'))})" if value["state"] != "pass" and _age(
                value, report.get("generated")) else ""
            print(f"  {value['state'].upper()}  {key}  {value['detail']}{mark}{when}")
            if value["action"] and not value.get("accepted"):
                print(f"    {value['action']}")
    if report.get("exposure"):
        print("\nExposure")
        for name, value in report["exposure"].items():
            chk = value["check"]
            level = f" [{chk['priority'].upper()}]" if chk.get("priority") and not chk.get("accepted") else ""
            print(f"  {name}: labelled {value['declared']}, observed {value['observed']}{level}  {chk['detail']}")
            for item in value["evidence"]:
                print(f"    Evidence: {item}")
            if chk.get("action") and not chk.get("accepted"):
                print(f"    {chk['action']}")
    if report.get("surface"):
        display_surface(report["surface"], report.get("generated"))
    for row in report.get("endpoint_changes", []):
        print("  Endpoint change: {service} {check} {before} -> {after}".format(**row))
    for row in report.get("surface_changes", []):
        print("  " + notify.surface_line(row))
    for row in report.get("exposure_changes", []):
        print("  Exposure change: {service} {before} -> {after}".format(**row))
    if report.get("notices"):
        print("\nNotices")
        for item in report["notices"]:
            print(f"  {item['text']}")
    if "changes" in report:
        print(f"\n{len(report['changes'])} finding change(s)")
        for row in report["changes"]:
            print("  " + notify.change_line(row))
    if report.get("metrics"):
        display_metrics(report["metrics"], bool(findings) or report["source"] not in ("Surface only", "Endpoint checks only"))


def display_surface(section, generated):
    sources = sorted({s for k, v in section.get("sources", {}).items() if not k.endswith(" errors") for s in v})
    print(f"\nSurface: {', '.join(section['zones']) or 'addresses only'}"
          + (f" (certificate logs: {', '.join(sources)})" if sources else ""))
    for gap in section.get("gaps", []):
        print(f"  COVERAGE  {gap}")
    tally = Counter(h["status"] for h in section["hosts"])
    if section["hosts"]:
        print("  Hostnames: " + ", ".join(f"{tally[s]} {s}" for s in ("tracked", "live", "historical", "unresolved")
                                          if tally[s]))
    for h in section["hosts"]:
        if h["status"] in ("tracked", "live"):
            wildcard = " (wildcard certificate)" if h["wildcard"] else ""
            print(f"    {h['status']:9} {h['host']}  {', '.join(h['addresses']) or 'no address'}{wildcard}")
    for a in section["addresses"]:
        ports = ", ".join(map(str, a["ports"])) or "none reported"
        note = f"  shared: {a['shared']}" if a.get("shared") else f"  ({a['note']})" if a.get("note") else ""
        print(f"    {a['address']:39} ports {ports}{note}")
    for f in section["findings"]:
        mark = f" (accepted by {f['accepted']['by']} until {f['accepted']['expires']})" if f.get("accepted") else ""
        print(f"  {f['priority'].upper():7} {f['target']}  {f['id']}  {f['detail']}{mark}")
        if not f.get("accepted"):
            print(f"          {f['action']}")
            if _age(f, generated):
                print(f"          Age: {_age(f, generated)}")


def display_metrics(m, dependencies=True):
    print("\nTime to fix")
    deadlines = ", ".join(f"{level} {m['deadlines'][level]} days" for level in LEVELS
                          if m.get("deadlines", {}).get(level) is not None)
    open_counts = ", ".join(f"{level} {m['open'][level]}" + (f" (oldest {m['oldest_open_days'][level]} days)"
                                                             if level in m.get("oldest_open_days", {}) else "")
                            for level in LEVELS if m.get("open", {}).get(level))
    if dependencies:
        print(f"  Open findings: {open_counts or 'none'}")
    overdue = ", ".join(f"{level} {m['overdue'][level]}" for level in LEVELS if m.get("overdue", {}).get(level))
    print(f"  Overdue: {overdue or 'none'}  (deadlines: {deadlines or 'none'})")
    for row in m.get("fixed_this_run", []):
        print(f"  Fixed: {row['advisory']} in {packages.label(row['package'])} on {row['service']} after "
              f"{row['days_open']} day(s)")
    if m.get("time_to_fix"):
        stats = "; ".join(f"{level} {s['fixed']} fixed, median {s['median_days']:g} days"
                          for level in LEVELS if (s := m["time_to_fix"].get(level)))
        print(f"  Last {timeline.HISTORY_DAYS} days: {stats}")


# Commands

def gate(report, fail_on, require_complete=False, sync_error=None):
    if require_complete:
        gaps = bool(report.get("gaps") or report.get("pending_findings")
                    or any(a.get("gaps") for a in report.get("services", {}).values()))
        unknown_endpoint = any(c["state"] == "unknown" for obs in report.get("endpoints", {}).values()
                               for c in obs["checks"].values())
        unknown_exposure = any(e["check"]["state"] == "unknown" for e in report.get("exposure", {}).values())
        gaps = gaps or bool((report.get("surface") or {}).get("gaps"))
        if gaps or unknown_endpoint or unknown_exposure or sync_error:
            print("Evidence incomplete; inspect coverage gaps, pending findings and unknown checks.", file=sys.stderr)
            return 4
    if sync_error:
        return 1
    if fail_on and blocking(report).intersection(LEVELS[:LEVELS.index(fail_on) + 1]):
        return 3
    return None


@contextlib.contextmanager
def lock(path):
    path = Path(path)
    try:
        handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        if time.time() - path.stat().st_mtime < 7200:
            raise ValueError(f"another watch run is using {path.parent}") from None
        path.unlink(missing_ok=True)
        handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    try:
        os.write(handle, str(os.getpid()).encode())
        os.close(handle)
        yield
    finally:
        path.unlink(missing_ok=True)


def deliver(text, report, args):
    if args.telegram:
        token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
        if not token or not chat:
            raise ValueError("--telegram needs TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in the environment")
        notify.telegram(text, token, chat)
    hook = args.webhook or os.environ.get("EXPOSURE_LEDGER_WEBHOOK")
    if hook:
        notify.webhook(text, hook, args.webhook_format, notify.summary(report))


def watch(args):
    state = Path(args.state)
    state.mkdir(parents=True, exist_ok=True)
    with lock(state / ".lock"):
        data = read(args.inventory)
        sbom_errors = sbomgen.generate_all(args.inventory, data, args.tool, preserve_bound=True) if args.refresh_sbom else {}
        latest, notified = state / "latest.json", state / "notified.json"
        baseline = read(latest) if latest.exists() else None
        settings = surface_settings(data, args.zone, args.address) if args.surface else None
        report, sync_error = run(inventory_path=args.inventory, sync=True, probe=args.check_exposure,
                                 vantage=args.vantage, baseline=baseline, sbom_errors=sbom_errors,
                                 surface_config=settings)
        if sync_error and baseline:
            # Keep the last good findings so the next successful run does not report them all as new.
            report.update(findings=baseline.get("findings", []), accepted=baseline.get("accepted", []),
                          fix_plan=baseline.get("fix_plan", []), changes=[], pending_findings=baseline.get("pending_findings", []),
                          carried_forward=baseline.get("carried_forward", baseline["generated"]))
            rules = timeline.policy(data)
            timeline.deadlines(report, rules, now())
            report["metrics"] = timeline.metrics(report, rules)
        sent = set(read(notified)) if notified.exists() else set()
        text, remember = notify.compose(report, baseline is None, args.alert_on, sent)
        print(text or "No changes since the last run.")
        if text:
            deliver(text, report, args)  # raises before state advances, so a failed alert is retried
        if not (sync_error and baseline is None):
            report["metrics"]["time_to_fix"] = timeline.record_fixes(state / "fixes.jsonl", report)
            save(latest, report)
            history = state / "history"
            history.mkdir(exist_ok=True)
            save(history / f"{now().strftime('%Y%m%dT%H%M%SZ')}.json", report)
            for old in sorted(history.glob("*.json"))[:-args.keep]:
                old.unlink()
        save(notified, sorted(remember))
    return gate(report, args.fail_on, args.require_complete, sync_error)


def offline_demo():
    folder = Path(__file__).resolve().parent / "examples"
    return run(inventory_path=folder / "inventory.json", evidence=read(folder / "demo-evidence.json"),
               endpoints=False)[0]


def start_interface(open_browser=True):
    import launcher
    app = launcher.LocalApp(browser_audit, offline_demo, browser_report, REPORT_FORMATS)
    launcher.serve(app, open_browser)


def browser_audit(url, raw_sbom=None):
    return run(url=url, raw_sbom=raw_sbom, sync=raw_sbom is not None, inspect_page=True)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Start with: python3 ledger.py start")
    if len(sys.argv) == 1:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return start_interface()
        print("Exposure Ledger\n\nOpen the local start screen:    python3 ledger.py start\n\nTry an offline sample report:  python3 ledger.py demo"
              "\nSet up your first service:      python3 ledger.py init"
              "\nSee every command:              python3 ledger.py --help")
        return
    subs = parser.add_subparsers(dest="command", required=True)
    start = subs.add_parser("start", help="open the local browser interface")
    start.add_argument("--no-browser", action="store_true", help="print the local address without opening a tab")
    demo = subs.add_parser("demo", help="create an offline sample report you can open in a browser")
    init = subs.add_parser("init", help="set up your first service interactively")
    init.add_argument("--out", type=Path, default=Path("local/inventory.json"))
    sync = subs.add_parser("sync", help="send package IDs to OSV, CVE IDs to FIRST, and download CISA KEV")
    sync.add_argument("inventory", type=Path)
    sync.add_argument("--out", required=True, type=Path)
    run_cmd = subs.add_parser("report", help="analyze local evidence offline")
    run_cmd.add_argument("inventory", type=Path)
    run_cmd.add_argument("--evidence", required=True, type=Path)
    run_cmd.add_argument("--previous", type=Path)
    run_cmd.add_argument("--out", type=Path)
    run_cmd.add_argument("--all", action="store_true", help="list every finding in full")
    audit = subs.add_parser("audit", help="check configured endpoints and correlate by service")
    targets = audit.add_mutually_exclusive_group(required=True)
    targets.add_argument("--url", help="hostname or HTTP(S) endpoint")
    targets.add_argument("--inventory", type=Path)
    sources = audit.add_mutually_exclusive_group()
    sources.add_argument("--evidence", type=Path, help="previously downloaded package evidence")
    sources.add_argument("--sync", action="store_true", help="fetch advisories, KEV and EPSS in this run")
    audit.add_argument("--check-exposure", action="store_true",
                       help="look up public DNS (Cloudflare/Google) and Shodan InternetDB for each endpoint")
    audit.add_argument("--vantage", choices=["unspecified", "internal", "external"], default="unspecified",
                       help="network vantage of this run; external HTTP responses require a public peer to confirm reachability")
    audit.add_argument("--refresh-sbom", action="store_true", help="regenerate SBOMs for entries with a source")
    audit.add_argument("--tool", choices=["auto", "trivy", "syft"], default="auto")
    audit.add_argument("--previous", type=Path)
    audit.add_argument("--out", type=Path)
    audit.add_argument("--fail-on", choices=LEVELS, help="exit 3 for this priority or higher")
    audit.add_argument("--all", action="store_true", help="list every finding in full")
    audit.add_argument("--inspect-page", action="store_true", help="review the configured URL's normal GET response for page security signals")
    show = subs.add_parser("show", help="read a saved report without network access")
    show.add_argument("snapshot", type=Path)
    show.add_argument("--all", action="store_true", help="list every finding in full")
    discover = subs.add_parser("discover", help="compare DNS record exports with configured hosts offline")
    discover.add_argument("--records", required=True, type=Path)
    discover.add_argument("--zone", required=True)
    discover.add_argument("--inventory", type=Path)
    discover.add_argument("--out", type=Path)
    sbom = subs.add_parser("sbom", help="generate SBOMs with Trivy or Syft for entries with a source or image")
    sbom.add_argument("inventory", type=Path)
    sbom.add_argument("--tool", choices=["auto", "trivy", "syft"], default="auto")
    vex = subs.add_parser("vex", help="export a saved report as a CycloneDX VEX document")
    vex.add_argument("snapshot", type=Path)
    vex.add_argument("--service")
    vex.add_argument("--out", required=True, type=Path)
    watch_cmd = subs.add_parser("watch", help="scheduled run: refresh, compare with the last run, alert on changes")
    watch_cmd.add_argument("inventory", type=Path)
    watch_cmd.add_argument("--state", required=True, type=Path, help="directory for the last report and history")
    watch_cmd.add_argument("--check-exposure", action="store_true")
    watch_cmd.add_argument("--vantage", choices=["unspecified", "internal", "external"], default="unspecified")
    watch_cmd.add_argument("--refresh-sbom", action=argparse.BooleanOptionalAction, default=True)
    watch_cmd.add_argument("--tool", choices=["auto", "trivy", "syft"], default="auto")
    watch_cmd.add_argument("--alert-on", choices=LEVELS, default="high",
                           help="lowest priority that triggers an alert for new findings (default high)")
    watch_cmd.add_argument("--telegram", action="store_true",
                           help="send alerts with TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID from the environment")
    watch_cmd.add_argument("--webhook", help="POST alerts here (or set EXPOSURE_LEDGER_WEBHOOK)")
    watch_cmd.add_argument("--webhook-format", choices=["generic", "slack", "discord"], default="generic")
    watch_cmd.add_argument("--keep", type=int, default=30, help="reports to keep in the history (default 30)")
    watch_cmd.add_argument("--fail-on", choices=LEVELS)
    surface_cmd = subs.add_parser("surface", help="hostnames from certificate logs and ports Shodan reports, "
                                                  "compared with the inventory")
    surface_cmd.add_argument("--inventory", type=Path)
    surface_cmd.add_argument("--previous", type=Path)
    surface_cmd.add_argument("--out", type=Path)
    surface_cmd.add_argument("--fail-on", choices=LEVELS)
    for cmd in (audit, watch_cmd):
        cmd.add_argument("--surface", action="store_true",
                         help="add the attack-surface check (certificate logs, public DNS, Shodan InternetDB)")
    for cmd in (audit, watch_cmd, surface_cmd):
        cmd.add_argument("--zone", action="append", default=[], help="a domain you own; repeatable")
        cmd.add_argument("--address", action="append", default=[],
                         help="a public IP address you own, or 'auto' for this machine's; repeatable")
    for cmd in (audit, run_cmd, watch_cmd, surface_cmd):
        cmd.add_argument("--require-complete", action="store_true", help="exit 4 for incomplete evidence")
    bind = subs.add_parser("bind", help="record a built release ID and the SHA-256 of its SBOM")
    bind.add_argument("--release-id", required=True)
    bind.add_argument("--sbom", type=Path, required=True)
    bind.add_argument("--out", type=Path, required=True)
    capture = subs.add_parser("capture", help="record the immutable image ID of a running Docker container")
    for field in ("service", "environment", "container"):
        capture.add_argument("--" + field, required=True)
    capture.add_argument("--out", type=Path, required=True)
    for cmd in (demo, audit, run_cmd, show):
        cmd.add_argument("--html", type=Path, metavar="FILE", help="write a standalone browser report")
    for cmd in (audit, run_cmd, surface_cmd):
        cmd.add_argument("--sarif", type=Path, metavar="FILE",
                         help="write SARIF 2.1.0 for GitHub code scanning; results point at the inventory")
    args = parser.parse_args()
    if args.command == "start":
        return start_interface(not args.no_browser)
    if args.command == "init":
        onboarding.initialize(args.out, read_bom)
        return
    if args.command == "demo":
        folder = Path(__file__).resolve().parent / "examples"
        path = args.html or Path(tempfile.mkdtemp(prefix="exposure-ledger-")) / "demo.html"
        inputs = {p.resolve() for p in folder.glob("*.json")}
        if path.resolve() in inputs:
            raise ValueError("output would overwrite a demo input")
        write_html(path, offline_demo())
        return
    if args.command == "bind":
        if args.out.resolve() == args.sbom.resolve():
            raise ValueError("output would overwrite the SBOM")
        if not args.release_id.strip():
            raise ValueError("supply the immutable ID of the release that produced this SBOM")
        asset = read_bom(args.sbom.read_bytes())
        save(args.out, dict(release_id=args.release_id, sbom_sha256=asset["sbom_sha256"]))
        print(f"Saved build record to {args.out}")
        return
    if args.command == "capture":
        save(args.out, deployment.capture(args.service, args.environment, args.container))
        print(f"Saved runtime observation to {args.out}")
        return

    if args.command == "discover":
        inputs = [p.resolve() for p in (args.records, args.inventory) if p]
        if args.out and args.out.resolve() in inputs:
            raise ValueError("output would overwrite an input file")
        services = read(args.inventory)["services"] if args.inventory else []
        result = dns_inventory.discover(read(args.records), args.zone, services)
        if args.out:
            save(args.out, result)
        print(f"{result['zone']} | {result['provider']} | {len(result['hosts'])} host record group(s)")
        for row in result["hosts"]:
            print(f"  {row['status']:16} {row['host']}  {', '.join(row['record_types'])}  {', '.join(row['services'])}")
        return
    if args.command == "show":
        report = read(args.snapshot)
        if report.get("format") not in REPORT_FORMATS:
            raise ValueError("unsupported report format")
        if args.html:
            if args.html.resolve() == args.snapshot.resolve():
                raise ValueError("output would overwrite the saved report")
            write_html(args.html, report)
        else:
            display(report, args.all)
        return
    if args.command == "vex":
        report = read(args.snapshot)
        if report.get("format") != REPORT:
            raise ValueError("VEX export needs a report from this version; run the report again")
        if args.out.resolve() == args.snapshot.resolve():
            raise ValueError("output would overwrite an input file")
        document = acceptance.vex(report, args.service)
        save(args.out, document)
        print(f"Saved {len(document['vulnerabilities'])} vulnerability statement(s) to {args.out}")
        return
    if args.command == "sbom":
        errors = sbomgen.generate_all(args.inventory, read(args.inventory), args.tool)
        for service in read(args.inventory)["services"]:
            if service.get("source") or service.get("image"):
                status = f"failed: {errors[service['name']]}" if service["name"] in errors else \
                    f"saved {sbomgen.location(args.inventory, service)}"
                print(f"{service['name']}: {status}")
        return 1 if errors else None
    if args.command == "watch":
        if args.keep < 1:
            raise ValueError("--keep must be at least 1")
        return watch(args)
    if args.command == "surface":
        data = read(args.inventory) if args.inventory else {}
        inputs = {p.resolve() for p in (args.inventory, args.previous) if p}
        if any(o and o.resolve() in inputs for o in (args.out, args.sarif)):
            raise ValueError("output would overwrite an input file")
        if args.out and args.sarif and args.out.resolve() == args.sarif.resolve():
            raise ValueError("--out and --sarif name the same file")
        report = surface_run(args.inventory, data, surface_settings(data, args.zone, args.address),
                             read(args.previous) if args.previous else None)
        if args.out:
            save(args.out, report)
        if args.sarif:
            save(args.sarif, sarif.document(report, args.inventory))
        display(report)
        return gate(report, args.fail_on, args.require_complete)

    inventory_path = getattr(args, "inventory", None)
    inputs = [p for p in (inventory_path, getattr(args, "evidence", None), getattr(args, "previous", None)) if p]
    if inventory_path:
        data = read(inventory_path)
        inputs.extend(loc for s in data["services"] if (loc := sbomgen.location(inventory_path, s)))
        for service in data["services"]:
            spec = service.get("deployment", {})
            if isinstance(spec, dict):
                inputs.extend(inventory_path.parent / spec[k] for k in ("build", "runtime") if k in spec)
        if isinstance(data.get("accepted"), str):
            inputs.append(inventory_path.parent / data["accepted"])
    if getattr(args, "out", None) and args.out.resolve() in {p.resolve() for p in inputs}:
        raise ValueError("output would overwrite an input file")
    if getattr(args, "html", None):
        protected = inputs + ([args.out] if args.out else [])
        if args.html.resolve() in {p.resolve() for p in protected}:
            raise ValueError("HTML output would overwrite an input or JSON output")
    if getattr(args, "sarif", None):
        protected = inputs + [p for p in (getattr(args, "out", None), getattr(args, "html", None)) if p]
        if args.sarif.resolve() in {p.resolve() for p in protected}:
            raise ValueError("SARIF output would overwrite an input or another output")
    sbom_errors = {}
    if getattr(args, "refresh_sbom", False) and inventory_path:
        sbom_errors = sbomgen.generate_all(inventory_path, read(inventory_path), args.tool, preserve_bound=True)
    if args.command == "sync":
        save(args.out, refresh(inventory(inventory_path, sbom_errors)))
        print(f"Saved evidence to {args.out}")
        return
    baseline = read(args.previous) if args.previous else None
    evidence = read(args.evidence) if args.evidence else None
    if args.command == "report":
        report, sync_error = run(inventory_path=inventory_path, evidence=evidence, baseline=baseline, endpoints=False)
    else:
        if (evidence is None and not args.sync and inventory_path
                and any(a["packages"] for a in inventory(inventory_path, sbom_errors).values())):
            parser.error("choose --evidence FILE or --sync for advisory lookups")
        settings = surface_settings(read(inventory_path) if inventory_path else {}, args.zone, args.address) \
            if args.surface else None
        report, sync_error = run(inventory_path=inventory_path, url=args.url, evidence=evidence, sync=args.sync,
                                 probe=args.check_exposure, vantage=args.vantage, baseline=baseline,
                                 sbom_errors=sbom_errors, surface_config=settings, inspect_page=args.inspect_page)
    if args.out:
        save(args.out, report)
    if args.sarif:
        save(args.sarif, sarif.document(report, inventory_path))
    if args.html:
        write_html(args.html, report)
    else:
        display(report, args.all)
    return gate(report, getattr(args, "fail_on", None), args.require_complete, sync_error)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as error:
        sys.exit(f"ledger: {error}")
