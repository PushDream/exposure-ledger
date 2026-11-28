# Exposure Ledger

Find out which known vulnerabilities in your deployed services matter first, and why. The ledger reads each service's SBOM, looks up published advisories (OSV), known exploitation (CISA KEV) and exploitation likelihood (FIRST EPSS), checks the service's endpoint, and **verifies whether the service is actually reachable from the internet instead of trusting its label**. Every priority comes with the rule that produced it, and every gap in coverage is reported rather than read as "all clear".

Python 3.11 or newer. Standard library only. Reports, comparisons and VEX export work offline.

What it does that dependency scanners usually don't:

- **Checks exposure.** Public DNS and Shodan provide address-level evidence. An HTTP response from a public peer during an external run confirms the configured endpoint is reachable from that vantage. For a private-labelled service, that confirmation raises an urgent finding.
- **Explains every priority.** For example: "high severity (CVSS 7.5), internet-facing; EPSS 31% chance of exploitation within 30 days".
- **Plans the fix.** One upgrade per package, ordered by the most serious finding it clears: "lodash 4.17.20 -> 4.17.21 clears 4 advisories".
- **Keeps a ledger of accepted risks.** Each acceptance records who, why and until when. It expires back into the open list, and it stops applying the day the vulnerability lands in CISA KEV. Accepted risks export as CycloneDX VEX.
- **Watches and alerts on change only.** A scheduled run sends Telegram or webhook messages when something new appears, gets worse, recovers or needs a decision. Nothing is sent when nothing changed.
- **One finding per vulnerability.** GitHub, PyPI, Debian and NVD identifiers for the same CVE are merged. A Debian security notice that bundles several CVEs is shown as "fixed together in" each one.

## Quick start

Describe your services in `local/inventory.json`. A `source` (a project directory, relative to the inventory) or an `image` (a container image) lets the ledger create the SBOM with [Trivy](https://trivy.dev) or [Syft](https://github.com/anchore/syft). An existing CycloneDX JSON file can be given as `sbom` instead.

```json
{
  "services": [
    {"name": "storefront", "owner": "web", "exposure": "public", "url": "https://shop.example.com/health", "source": "../storefront"},
    {"name": "worker", "owner": "payments", "exposure": "private", "image": "ghcr.io/example/worker:1.8.2"}
  ]
}
```

```sh
python3 ledger.py sbom local/inventory.json
python3 ledger.py audit --inventory local/inventory.json --sync --check-exposure --out local/audit.json
python3 ledger.py show local/audit.json --all
```

Try it without any network access:

```sh
python3 ledger.py report examples/inventory.json --evidence examples/demo-evidence.json
python3 -m unittest -v
```

The synthetic example puts the same package in a public storefront and a private receipt worker. The storefront gets urgent priority and the worker gets high priority. The report shows an SBOM dependency path for each and names both services under the shared dependency. Example identifiers and advisories are fictional.

## Inventory

| Field | Meaning |
| --- | --- |
| `name`, `owner` | Required. Names must be unique. |
| `exposure` | Required. `public`, `private` or `unknown`. This is the label the exposure check verifies. |
| `url` | Optional endpoint for HTTP and TLS checks and the exposure check. A bare hostname selects HTTPS. |
| `sbom` | A CycloneDX JSON file, relative to the inventory. |
| `source` / `image` | Instead of `sbom`: a directory or container image for `ledger.py sbom`. The SBOM is written to `.ledger/sbom/` next to the inventory. |

Every entry needs a `url`, an SBOM or a source. Top-level `accepted` holds accepted risks, either as a list or as a path to a JSON file (see below).

## Commands

| Command | Network | Does |
| --- | --- | --- |
| `sbom INVENTORY` | Only to pull images you name | Generates SBOMs with Trivy (preferred) or Syft. `--tool` chooses. |
| `sync INVENTORY --out FILE` | OSV, FIRST, GitHub | Saves advisory, KEV and EPSS evidence. A failed sync leaves the previous evidence file intact. |
| `report INVENTORY --evidence FILE` | None | Analyzes saved evidence. `--previous` compares with an earlier report. |
| `audit --inventory FILE` or `audit --url HOST` | Endpoints; with `--sync` the feeds; with `--check-exposure` DNS and Shodan | Endpoint checks plus findings in one report. `--fail-on` exits 3 at that priority or above. |
| `show REPORT` | None | Prints a saved report. `--all` lists every finding in full. |
| `vex REPORT --out FILE` | None | Exports one service's findings and decisions as a CycloneDX 1.6 VEX document. |
| `discover --zone Z --records FILE` | None | Compares a Route 53 or Cloudflare DNS export with the inventory to find hosts nobody tracks. |
| `watch INVENTORY --state DIR` | As audit, plus your alert channel | A scheduled run that alerts only on change. |

`audit` and `watch` take `--vantage internal|external` to record where the run came from. `--refresh-sbom` regenerates SBOMs before an audit; `watch` regenerates them by default (`--no-refresh-sbom` turns that off).

## How priorities are decided

The first rule that applies wins.

| Evidence | Internet-facing | Not internet-facing |
| --- | --- | --- |
| Listed in CISA KEV (known exploited) | urgent | high |
| Debian rates the issue unimportant for its packages | low | low |
| Critical or high severity | high | review |
| Medium or unknown severity | review | low |
| Low severity | low | low |

An EPSS score of 10% or more raises a review or low finding by one level. Only KEV and exposure mismatches reach urgent.

Severity is the highest CVSS 3.x base score the ledger can compute from the advisory's vector; failing that, GitHub's or Ubuntu's severity label. A service counts as internet-facing when its label is `public` or the exposure check proves it is reachable.

A KEV match establishes known exploitation in the wild, and a KEV entry linked to ransomware campaigns is shown as such. Whether a particular service runs the affected code still needs review.

## Exposure evidence

`--check-exposure` asks three questions for each endpoint and records the answers with the report:

1. **Where does the internet resolve this name?** Public DNS over HTTPS (Cloudflare, falling back to Google). A name that resolves only to private addresses, or not at all, is "not public".
2. **Has anyone on the internet seen this port open?** [Shodan InternetDB](https://internetdb.shodan.io), which lists the ports Shodan's own scanners found open on an address. The ledger scans nothing itself. Shodan's data can be days old, and on shared hosting or a CDN it describes the shared address.
3. **Did the service answer a request from outside?** Run from outside your network with `--vantage external`. Confirmation requires an HTTP response from a globally routable peer IP. The flag records the operator’s description of the vantage.

| Label | Evidence | Result |
| --- | --- | --- |
| private | internet-reachable | **urgent**: restrict access or relabel |
| private | publicly resolvable | **high**: confirm it is firewalled or remove the record |
| unknown | reachable or resolvable | review: label it |
| public | not public | review: the label may be stale |

Services without a URL are listed as "not verified".

## Accepted risks and VEX

```json
"accepted": [
  {"service": "home-page", "id": "hsts", "reason": "GitHub Pages cannot send an HSTS header",
   "by": "owusu", "expires": "2027-05-31"},
  {"service": "worker", "id": "CVE-2024-35195", "package": "pkg:pypi/requests", "status": "not_affected",
   "justification": "code_not_reachable", "reason": "We never pass verify=False", "by": "payments", "expires": "2027-02-28"}
]
```

- `id` matches any identifier of a finding (CVE, GHSA, distribution ID) or a check name (`hsts`, `expiry`, `response`, `certificate`, `https`, `exposure`).
- `service` can be `*`. `package` limits an acceptance to one package, or one exact version if it includes one.
- `reason`, `by` and `expires` are required. Acceptances within 14 days of expiry produce a notice. Expired ones return the finding to the open list.
- An acceptance stops applying when the vulnerability appears in CISA KEV, unless it says `"covers_kev": true`.
- An acceptance that matches nothing produces a notice, so stale decisions get cleaned up.
- `status: "not_affected"` needs a CycloneDX justification and exports as `not_affected`. Plain acceptances export as `exploitable` with response `will_not_fix`. Open findings export as `in_triage`. VEX entries point back into the original SBOM by BOM-Link when the SBOM has a serial number.

Endpoint acceptances apply per service, including when several services share a URL. The KEV override accepts only JSON booleans. Accepted findings and checks do not count for `--fail-on` or alerts.

## Fix plan

For each package, the planner compares candidate fixed releases against the saved OSV ranges and affected versions, including reintroductions and records merged under a shared advisory ID. It recommends the lowest common verified candidate and reports how many advisories it clears. When individual fixes conflict, it withholds the combined recommendation. Older evidence files can still show an individual reported fix. Run `sync` again to collect the ranges required for a verified plan. Debian and Ubuntu versions are compared with dpkg's rules. Other ecosystems use a careful heuristic, so check the target against the package's own release notes before upgrading across a major version.

## Watching and alerts

```sh
# every morning at 07:00 (crontab)
0 7 * * * cd /path/to/ledger && TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=... \
  python3 ledger.py watch local/inventory.json --state local/state --check-exposure --telegram
```

The first run sends a baseline. Later runs send a message only for new or raised findings at `--alert-on` priority or above (default high), resolved ones, endpoint and exposure state changes, and notices such as expiring acceptances. Each notice is sent once.

- Webhooks: `--webhook URL` or `EXPOSURE_LEDGER_WEBHOOK`, with `--webhook-format generic|slack|discord`.
- If the alert cannot be delivered, the state is not advanced, so the next run tries again.
- If the advisory feeds fail, the last good findings are kept, endpoint results still update, and the outage is reported once.
- `--state DIR` keeps `latest.json`, the last `--keep` reports (default 30) and the notices already sent. A lock prevents overlapping runs.

To prove external reachability, run the same inventory from outside your network, for example a scheduled GitHub Actions job with `--vantage external`.

## Coverage

- **Language packages:** npm, PyPI, Maven, Go, NuGet, RubyGems, Cargo, Composer, Hex, Pub and Swift. Package URL qualifiers such as `?type=jar` are accepted.
- **Linux distributions:** Debian, Ubuntu and Alpine packages, looked up by source package and release from Trivy or Syft SBOMs.
- **Not covered:** RPM-based distributions, CocoaPods, Conan and GitHub Actions. These appear in the report as a single coverage line per reason, with examples, instead of silently passing.

The dependency path shows one shortest declared route from the SBOM root when the graph supplies one.

Coverage messages identify missing lookups and stale timestamps. The freshness windows are seven days for the evidence fetch and thirty days for the SBOM and the KEV catalog. Comparisons match findings by any shared identifier, so a CVE assigned later to a GitHub advisory is not reported as new. A disappearance is labelled "coverage uncertain" when that package's lookup, the SBOM or the evidence is incomplete; "no longer observed" otherwise.

## What leaves your machine

| Step | Sent to | What |
| --- | --- | --- |
| `sync`, `--sync` | OSV (Google) | Package names and versions; private package names can disclose internal dependencies |
| `sync`, `--sync` | FIRST | CVE identifiers found for your packages |
| `sync`, `--sync` | GitHub | A download of CISA's KEV catalog; nothing about you |
| `--check-exposure` | Cloudflare or Google DNS | Endpoint hostnames |
| `--check-exposure` | Shodan InternetDB | Public IP addresses of your endpoints |
| `audit`, `watch` | Your endpoints | One HEAD (or GET) request each |
| `watch` | Telegram or your webhook | Alert text |
| `sbom` with `image` | The image's registry | Image pulls |

Provider specifications: [OSV](https://google.github.io/osv.dev/post-v1-query/), [CISA KEV](https://github.com/cisagov/kev-data), [FIRST EPSS](https://www.first.org/epss/api), [CycloneDX](https://cyclonedx.org/docs/1.6/json/), [Shodan InternetDB](https://internetdb.shodan.io/docs).
