# Exposure Ledger

Check a web service from the machine running the CLI, identify DNS records missing from your inventory, and prioritize published dependency advisories across deployed services. Python 3.11 or newer is sufficient.

## Check one endpoint

Replace the example hostname with a service you operate. A bare hostname selects HTTPS. A URL can specify a port and health-check path.

```sh
python3 ledger.py audit --url https://your-service.example/health --out first.json
python3 ledger.py audit --url https://your-service.example/health --previous first.json --out latest.json
python3 ledger.py show latest.json
```

The report records the connected peer IP, HTTP status, negotiated TLS version, verified certificate expiry and presence of a positive HSTS max-age. Redirects are recorded at the configured endpoint. The client sends HEAD and retries with GET if the service returns 405 or 501. It reads response headers and closes the connection. The TLS check uses the local trust store. A failed connection leaves unobserved checks marked unknown.

A successful request confirms reachability from the machine that ran it. Run the CLI from the network whose perspective you need. Supply the service's public or private classification in your inventory when ranking dependency findings.

## Find gaps in your DNS inventory

Use a complete Route 53 list-resource-record-sets JSON export or a single-page Cloudflare DNS records API response. This command runs offline and accepts an optional monitoring inventory.

```sh
python3 ledger.py discover --zone example.test --records examples/dns-records.json --inventory examples/inventory.json
```

The bundled example finds an untracked assets hostname and a tracked storefront. Discovery groups A, AAAA and CNAME records within the supplied zone, including Route 53 aliases, and labels wildcard records separately. A configured-only name may be covered by a wildcard or another DNS view. The export describes DNS configuration. Endpoint checks establish whether a particular web service responds.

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
    {"name": "checkout", "owner": "payments", "exposure": "public", "url": "https://checkout.example/health", "sbom": "checkout.cdx.json"}
  ]
}
```

SBOM paths are relative to the inventory file. Use a unique service name for each deployment you want tracked. The online sync submits the supported package URLs, including names and versions, to OSV and downloads CISA's catalog from its GitHub mirror. Package names can disclose private dependencies. Reporting and comparisons work entirely offline.

```sh
python3 ledger.py sync local/inventory.json --out local/evidence.json
python3 ledger.py report local/inventory.json --evidence local/evidence.json --out local/first.json
```

To collect a combined report, run the following command with your configured service URLs. An inventory entry can supply a URL, an SBOM, or both. Each endpoint result and package finding uses the service identity in that entry.

```sh
python3 ledger.py audit --inventory local/inventory.json --evidence local/evidence.json --out local/audit.json --fail-on high
```

Use `--sync` in place of `--evidence FILE` to fetch advisories in the same run. If a feed fails during a combined audit, the CLI saves available endpoint observations, marks the advisory coverage gap and exits 1. The separate sync command preserves the last complete evidence file.

For automated checks, `--fail-on` accepts urgent, high or review and returns exit code 3 when a check meets the threshold. A certificate verification failure, expiry within 14 days, a server error or an unavailable endpoint receives high priority. Cleartext HTTP, a missing positive HSTS max-age or a 4xx response receives review priority. A 401 or 403 can be intentional. Without a gate, completed observations exit 0 even if an endpoint is down. Use `--previous` with the same evidence source for endpoint state transitions and dependency finding changes.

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
