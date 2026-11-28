"""Compare OSV record IDs per package version on the same public CycloneDX inputs."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ledger
import packages

COHORTS = {
    "earlier": ["pkg:npm/lodash@4.17.20", "pkg:pypi/requests@2.31.0",
                "pkg:maven/org.apache.commons/commons-text@1.9", "pkg:cargo/tokio@1.18.0"],
    "later": ["pkg:npm/lodash@4.17.21", "pkg:pypi/requests@2.32.3",
              "pkg:maven/org.apache.commons/commons-text@1.10.0", "pkg:cargo/tokio@1.38.0"],
}


def compare(scanner, folder, cohort, keys):
    stamp = ledger.now().isoformat()
    bom = folder / f"{cohort}.cdx.json"
    ledger.save(bom, {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                      "metadata": {"timestamp": stamp}, "components": [
                          {"type": "library", "name": packages.osv_name(k), "version": packages.version(k),
                           "purl": k, "bom-ref": k} for k in keys]})
    evidence = {"format": "exposure-evidence/2", "source": "OSV benchmark", "fetched": stamp,
                "kev_published": stamp, "kev": {}, "packages": {k: ledger.lookup(k) for k in keys}}
    inv = folder / "inventory.json"
    ledger.save(inv, {"services": [{"name": cohort, "owner": "benchmark", "exposure": "unknown", "sbom": bom.name}]})
    report, _ = ledger.run(inventory_path=inv, evidence=evidence, endpoints=False)
    actual = {k: set() for k in keys}
    for f in report["findings"]:
        actual[f["package"]].update(f["osv_ids"] + f["related"])
    output = folder / f"{cohort}.osv.json"
    proc = subprocess.run([scanner, "scan", "source", "--all-packages", "--all-vulns", "--format", "json", "--output-file",
                           str(output), "-L", str(bom)], capture_output=True, text=True, timeout=300)
    if proc.returncode not in (0, 1) or not output.exists():
        raise RuntimeError(f"OSV-Scanner exited {proc.returncode}: {proc.stderr}")
    ids = {(packages.LANGUAGE[packages.parse(k)["type"]], packages.osv_name(k), packages.version(k)): k for k in keys}
    reference = {}
    for source in ledger.read(output)["results"]:
        for row in source["packages"]:
            p = row["package"]
            key = ids[(p["ecosystem"], p["name"], p["version"])]
            reference.setdefault(key, set()).update(v["id"] for v in row.get("vulnerabilities", []))
    if set(reference) != set(keys):
        raise ValueError(f"OSV-Scanner did not inventory every input: {set(keys) - reference.keys()}")
    return [{"package": k, "common": sorted(actual[k] & reference[k]), "ledger_only": sorted(actual[k] - reference[k]),
             "scanner_only": sorted(reference[k] - actual[k])} for k in keys]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner", default="osv-scanner")
    args = parser.parse_args()
    version = subprocess.check_output([args.scanner, "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as directory:
        results = [row for name, keys in COHORTS.items() for row in compare(args.scanner, Path(directory), name, keys)]
    print(json.dumps(dict(scanner=version, generated=ledger.now().isoformat(), results=results), indent=2))
    sys.exit(int(any(r["ledger_only"] or r["scanner_only"] for r in results)))
