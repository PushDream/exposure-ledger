"""Local, evidence-based vulnerability triage for deployed services."""
from collections import deque
import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

OSV = "https://api.osv.dev/v1/query"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
SUPPORTED = {"npm", "pypi", "maven", "golang", "nuget", "gem", "cargo", "composer"}
LEVELS = ["urgent", "high", "review"]


def now():
    return dt.datetime.now(dt.timezone.utc)


def read(path):
    return json.loads(Path(path).read_bytes())


def save(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            json.dump(data, f, indent=2, sort_keys=True, allow_nan=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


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


def inventory(path):
    assets = {}
    for service in read(path)["services"]:
        name, owner, exposure = (service[k] for k in ("name", "owner", "exposure"))
        if not name.strip() or not owner.strip() or name in assets:
            raise ValueError("each service needs a unique name and an owner")
        if exposure not in {"public", "private", "unknown"}:
            raise ValueError(f"{name} has invalid exposure")
        path_to_bom = Path(path).parent / service["sbom"]
        raw = path_to_bom.read_bytes()
        bom = json.loads(raw)
        if bom["bomFormat"] != "CycloneDX":
            raise ValueError(f"{path_to_bom} must be a CycloneDX JSON inventory")
        meta = bom.get("metadata", {})
        pending = list(bom.get("components", []))
        if meta.get("component"):
            pending.append(meta["component"])
        warnings = []
        packages = set()
        refs = {}
        while pending:
            component = pending.pop()
            pending.extend(component.get("components", []))
            purl = component.get("purl", "")
            if component.get("bom-ref"):
                refs[component["bom-ref"]] = purl
            match = re.fullmatch(r"pkg:([a-z0-9.+-]+)/([^?#]+)", purl)
            if (match and match[1] in SUPPORTED and
                    re.fullmatch(r".+@[^/@\s]+", match[2])):
                packages.add(purl)
            else:
                warnings.append(f"unassessed component: {component.get('name', purl) or '(unnamed)'}")
        if not packages:
            warnings.append("no supported versioned packages")
        stale = age_warning(meta.get("timestamp"), 30, "SBOM")
        if stale:
            warnings.append(stale)
        assets[name] = dict(owner=owner, exposure=exposure, packages=sorted(packages),
                            dependency_paths=dependency_paths(bom, refs),
                            sbom_sha256=hashlib.sha256(raw).hexdigest(), gaps=sorted(set(warnings)))
    if not assets:
        raise ValueError("inventory is empty")
    return assets


def fetch(url, payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    request = Request(url, data=body, headers={"Content-Type": "application/json",
                                               "User-Agent": "ExposureLedger/1"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=35) as response:
                return json.load(response)
        except HTTPError as err:
            if err.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise
        except (TimeoutError, URLError):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


def lookup(purl):
    query = {"package": {"purl": purl}}
    rows = {}
    tokens = set()
    while True:
        page = fetch(OSV, query)
        for vuln in page.get("vulns", []):
            if not vuln.get("withdrawn"):
                rows[vuln["id"]] = {k: vuln.get(k) for k in ("id", "summary", "aliases")}
        token = page.get("next_page_token")
        if not token:
            return list(rows.values())
        if token in tokens:
            raise ValueError("OSV returned a repeated page token")
        tokens.add(token)
        query["page_token"] = token


def refresh(assets):
    catalog = fetch(KEV)
    kev = {v["cveID"]: v["requiredAction"] for v in catalog["vulnerabilities"]}
    packages = sorted({p for a in assets.values() for p in a["packages"]})
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        matches = dict(zip(packages, pool.map(lookup, packages)))
    return dict(format="exposure-evidence/1", source="OSV and CISA KEV", fetched=now().isoformat(),
                kev_published=catalog["dateReleased"], kev=kev, packages=matches)


def analyze(assets, evidence):
    if evidence["format"] != "exposure-evidence/1":
        raise ValueError("unsupported evidence file")
    warnings = [msg for key, days in (("fetched", 7), ("kev_published", 30))
                if (msg := age_warning(evidence[key], days, key))]
    findings = []
    for name, asset in assets.items():
        for purl in asset["packages"]:
            if purl not in evidence["packages"]:
                asset["gaps"].append(f"missing advisory lookup: {purl}")
                continue
            for vuln in evidence["packages"][purl]:
                ids = {vuln["id"], *(vuln.get("aliases") or [])}
                exploited = sorted(ids.intersection(evidence["kev"]))
                public = asset["exposure"] == "public"
                priority = "urgent" if exploited and public else "high" if exploited or public else "review"
                findings.append(dict(service=name, package=purl, advisory=vuln["id"],
                                     summary=vuln.get("summary") or vuln["id"], priority=priority,
                                     dependency_path=asset["dependency_paths"].get(purl),
                                     kev=exploited, actions=sorted({evidence["kev"][i] for i in exploited})))
    findings.sort(key=lambda f: (LEVELS.index(f["priority"]), f["package"], f["advisory"], f["service"]))
    return dict(format="exposure-report/1", generated=now().isoformat(), source=evidence["source"],
                fetched=evidence["fetched"], kev_published=evidence["kev_published"],
                gaps=warnings, services=assets, findings=findings)


def changes(previous, report):
    if previous["format"] != report["format"] or previous["source"] != report["source"]:
        raise ValueError("baseline needs the same report format and evidence source")
    def index(data):
        return {(f["service"], f["package"], f["advisory"]): f for f in data["findings"]}
    before, after = index(previous), index(report)
    result = []
    for key in sorted(before.keys() | after.keys()):
        if key not in before:
            status = "newly observed"
        elif key not in after:
            asset = report["services"].get(key[0])
            status = ("coverage uncertain" if not asset or asset["gaps"] or report["gaps"]
                      else "no longer observed")
        elif before[key]["priority"] != after[key]["priority"]:
            status = f"priority {before[key]['priority']} -> {after[key]['priority']}"
        else:
            continue
        result.append(dict(status=status, service=key[0], package=key[1], advisory=key[2]))
    return result


def display(report):
    print(f"Evidence: {report['source']} | retrieved {report['fetched']}")
    for msg in report["gaps"]:
        print(f"  COVERAGE  {msg}")
    for name, asset in report["services"].items():
        print(f"{name} ({asset['exposure']}, owner {asset['owner']}) | {len(asset['packages'])} package(s)")
        for gap in asset["gaps"]:
            print(f"  COVERAGE  {gap}")
    print(f"\n{len(report['findings'])} service/package/advisory match(es)")
    for f in report["findings"]:
        print(f"  {f['priority'].upper()}  {f['service']}  {f['package']}  {f['advisory']}  {f['summary']}")
        if f["kev"]:
            print(f"    Known exploited: {', '.join(f['kev'])}. {' '.join(f['actions'])}")
        if f["dependency_path"]:
            print("    Dependency path: " + " -> ".join(f["dependency_path"]))
    shared = {}
    for finding in report["findings"]:
        shared.setdefault(finding["package"], set()).add(finding["service"])
    for package, services in sorted(shared.items()):
        if len(services) > 1:
            print(f"  Shared dependency: {package} affects {', '.join(sorted(services))}")
    if "changes" in report:
        print(f"\n{len(report['changes'])} finding change(s)")
        for row in report["changes"]:
            print("  {status}: {service} {package} {advisory}".format(**row))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    sync = subs.add_parser("sync", help="send versioned package IDs to OSV and download CISA KEV")
    sync.add_argument("inventory", type=Path)
    sync.add_argument("--out", required=True, type=Path)
    run = subs.add_parser("report", help="analyze local evidence offline")
    run.add_argument("inventory", type=Path)
    run.add_argument("--evidence", required=True, type=Path)
    run.add_argument("--previous", type=Path)
    run.add_argument("--out", type=Path)
    args = parser.parse_args()
    inputs = [args.inventory] + [args.inventory.parent / row["sbom"] for row in read(args.inventory)["services"]]
    inputs.extend(p for p in (getattr(args, "evidence", None), getattr(args, "previous", None)) if p)
    if args.out and args.out.resolve() in {p.resolve() for p in inputs}:
        raise ValueError("output would overwrite an input file")
    assets = inventory(args.inventory)
    if args.command == "sync":
        save(args.out, refresh(assets))
        print(f"Saved evidence to {args.out}")
        return
    report = analyze(assets, read(args.evidence))
    if args.previous:
        report["changes"] = changes(read(args.previous), report)
    if args.out:
        save(args.out, report)
    display(report)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as error:
        sys.exit(f"ledger: {error}")
