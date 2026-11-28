# Exposure Ledger

Exposure Ledger answers a maintenance question. Which deployed services warrant attention first when a dependency has a published advisory?

Give it a CycloneDX JSON software bill of materials (SBOM) for each release, the service owner, and whether that service is public, private, or of unknown exposure. It checks exact package identifiers against OSV, joins advisory IDs and aliases to the CISA Known Exploited Vulnerabilities catalog, and produces a terminal report or a JSON snapshot. It records the SHA-256 of each supplied SBOM. The operator supplies the deployment mapping and exposure classification.

## Try the offline demo

Use Python 3.11 or newer. The CLI uses the standard library.

```sh
python3 ledger.py report examples/inventory.json --evidence examples/demo-evidence.json
python3 -m unittest -v
```

The synthetic example puts the same package in a public storefront and a private receipt worker. The storefront gets urgent priority and the worker gets high priority. The report shows an SBOM dependency path for each and names both services under the shared dependency. Example identifiers and advisories are fictional.

## Check a deployment

Create a local directory for inventories, SBOMs, evidence and reports. Copy your deployed release's CycloneDX JSON into it. Start with this content in `local/inventory.json`.

```json
{
  "services": [
    {"name": "checkout", "owner": "payments", "exposure": "public", "sbom": "checkout.cdx.json"}
  ]
}
```

SBOM paths are relative to the inventory file. Use a unique service name for each deployment you want tracked. The online sync submits the supported package URLs, including names and versions, to OSV and downloads CISA's catalog from its GitHub mirror. Package names can disclose private dependencies. Reporting and comparisons work entirely offline.

```sh
python3 ledger.py sync local/inventory.json --out local/evidence.json
python3 ledger.py report local/inventory.json --evidence local/evidence.json --out local/first.json
```

After a release, update the SBOM, repeat the sync, then compare snapshots.

```sh
python3 ledger.py report local/inventory.json --evidence local/evidence.json --previous local/first.json --out local/current.json
```

## Reading the results

| Priority | Evidence |
| --- | --- |
| Urgent | Public service with an advisory linked to a CISA KEV entry |
| High | Any other KEV match, or another advisory on a public service |
| Review | Other advisory matches on private services or services of unknown exposure |

A KEV match establishes known exploitation of the vulnerability in the wild. Whether a particular service executes the affected code still needs review. Follow the advisory and CISA action, update the dependency, and compare the next release. The dependency path shows one shortest declared route from the SBOM root when the graph supplies one. Additional aliases can cause overlapping advisories from different providers.

The reader handles nested CycloneDX components with versioned, unqualified package URLs for npm, PyPI, Maven, Go, NuGet, RubyGems, Cargo, and Composer. Other components appear as coverage gaps. A missing dependency edge leaves the path unknown. Results depend on SBOM completeness and OSV coverage.

Coverage messages identify missing lookups and absent or stale timestamps. The freshness windows are seven days for the evidence fetch and thirty days for the SBOM and catalog publication. Diffs track service, exact package version and advisory ID. An upgrade can produce both a disappearance and a new match. A disappearance with missing or stale coverage is labeled “coverage uncertain.” A failed sync leaves any previous evidence file intact.

Provider specifications are available from [OSV](https://google.github.io/osv.dev/post-v1-query/), [CISA](https://github.com/cisagov/kev-data), and [CycloneDX](https://cyclonedx.org/docs/1.6/json/).
