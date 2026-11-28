# Exposure Ledger

Find out which known vulnerabilities in your deployed services matter first, and why. The ledger reads each service's SBOM, looks up published advisories (OSV), known exploitation (CISA KEV) and exploitation likelihood (FIRST EPSS), checks the service's endpoint, and **verifies whether the service is actually reachable from the internet instead of trusting its label**. Every priority comes with the rule that produced it, and every gap in coverage is reported rather than read as "all clear".

Python 3.11 or newer. Standard library only. Reports, comparisons and VEX export work offline.

## Start here

On a Mac, double-click **Start Exposure Ledger.command** in the project folder. The start screen opens in your browser. The launcher uses Python 3.11 or newer.

From a terminal, run:

```sh
python3 ledger.py start
```

Under **Check a deployed app**, enter the service URL and select the deployed build’s CycloneDX JSON software bill of materials (up to 16 MiB). Choose **Run dependency and endpoint checks** to see affected packages, their priorities, and a fix plan when advisory evidence identifies an action. The lookup sends package identifiers and versions to OSV, fetches the KEV catalog, and queries FIRST for scores on matched CVEs. The supplied SBOM describes the build you selected. The browser workflow does not independently verify which build is running.

Leave the file empty and choose **Run check** for a website check. Ledger requests the exact URL once using GET and reviews HTTP, TLS, and the presence of a Content-Security-Policy response header on HTML pages. For uncompressed text, HTML, or JSON server errors, it inspects up to the first 32 KiB for recognizable database diagnostics. Reports store the observation and omit the response body. The **Website checks** section explains what Ledger inspected. SQL injection, cross-site scripting, and cross-account access remain untested by this workflow. Use `audit --url URL --inspect-page` for the same page checks from the CLI.

**Try the demo** opens a fictional report offline. **Choose JSON file** opens an existing Ledger report locally. From any report, you can return to the start screen or save a copy as HTML or JSON.

For a certificate test, enter `https://expired.badssl.com`. If the TLS verifier reaches the expired certificate, the report shows **certificate has expired**. If the connection resets before verification finishes, the report shows **Inconclusive**. Retry and compare with `https://badssl.com`. A URL-only check does not assess software dependencies. [BadSSL test endpoints](https://badssl.com/)

The interface uses a temporary loopback address and keeps the last five reports in memory. Choose **Quit** on the start screen or press Ctrl+C in the launcher's terminal to stop it. Use `start --no-browser` to print the local address without opening a tab.

To save an inventory for repeated CLI audits, run the guided setup:

```sh
python3 ledger.py init
```

Enter the service URL and follow the prompts. A software bill of materials (SBOM) is optional for a web endpoint check. Setup saves your answers to `local/inventory.json` and prints the audit command. It leaves existing inventories intact.

To convert a saved JSON report to HTML or choose where to save the demo:

```sh
python3 ledger.py show local/audit.json --html local/audit.html
python3 ledger.py demo --html demo.html
```

Use `--html FILE` on `audit` or `report` to create the browser view directly. Add `--out FILE.json` to keep a snapshot for later comparisons. Both formats contain the service details in the report.

## Features

- **Checks exposure.** Public DNS and Shodan provide address-level evidence. An HTTP response from a public peer during an external run confirms the configured endpoint is reachable from that vantage. For a private-labelled service, that confirmation raises an urgent finding.
- **Explains every priority.** For example: "high severity (CVSS 7.5), internet-facing; EPSS 31% chance of exploitation within 30 days".
- **Plans the fix.** One upgrade per package, ordered by the most serious finding it clears: "lodash 4.17.20 -> 4.17.21 clears 4 advisories".
- **Keeps a ledger of accepted risks.** Each acceptance records who, why and until when. It expires back into the open list, and it stops applying the day the vulnerability lands in CISA KEV. Accepted risks export as CycloneDX VEX.
- **Watches and alerts on change only.** A scheduled run sends Telegram or webhook messages when something new appears, gets worse, recovers or needs a decision. Nothing is sent when nothing changed.
- **Flags malicious packages.** Hijacked and typo-squatted packages (OSV `MAL-` records and GitHub malware advisories) are urgent on every service, with "remove it" instead of an upgrade.
- **Maps the attack surface from public sources.** Hostnames from certificate logs and ports Shodan has reported on your addresses are compared with the inventory, so forgotten subdomains and unexpected open ports become findings. Nothing connects to your hosts.
- **Tracks time to fix.** Every finding keeps its first-seen date across releases and upgrades. Deadlines per priority (7, 30 and 90 days by default) produce an alert once when passed, and a fix log reports median days to fix.
- **One finding per vulnerability.** GitHub, PyPI, Debian and NVD identifiers for the same CVE are merged. A Debian security notice that bundles several CVEs is shown as "fixed together in" each one.
- **Reports to GitHub code scanning.** `--sarif FILE` writes SARIF 2.1.0, and the repository is a GitHub Action, so findings appear in the Security tab with the ledger's priority, reason and fix.

## Configure an inventory by hand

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

Top-level `surface` (`{"zones": ["example.com"], "addresses": ["auto"]}`) configures the attack-surface check, and `deadlines` (`{"urgent": 7, "high": 30, "review": 90, "low": null}`) overrides the default fix deadlines in days; `null` means no deadline.

Every entry needs a `url`, an SBOM or a source. Top-level `accepted` holds accepted risks, either as a list or as a path to a JSON file (see below).

## Commands

| Command | Network | Does |
| --- | --- | --- |
| `start [--no-browser]` | Local browser and the selected service. With an SBOM, also OSV, GitHub’s KEV mirror and FIRST. | Open the start screen. |
| `demo [--html FILE]` | None | Create and explore a sample browser report. |
| `init [--out FILE]` | None | Set up a service through interactive prompts. |
| `bind --release-id ID --sbom FILE --out BUILD` | None | Bind a build’s immutable release ID to its SBOM bytes. |
| `capture --service NAME --environment ENV --container NAME --out RUNTIME` | Configured Docker daemon | Record the image ID of a running container. |
| `sbom INVENTORY` | Only to pull images you name | Generates SBOMs with Trivy (preferred) or Syft. `--tool` chooses. |
| `sync INVENTORY --out FILE` | OSV, FIRST, GitHub | Saves advisory, KEV and EPSS evidence. A failed sync leaves the previous evidence file intact. |
| `report INVENTORY --evidence FILE` | None | Analyzes saved evidence. `--previous` compares with an earlier report. |
| `audit --inventory FILE` or `audit --url HOST` | Endpoints; with `--sync` the feeds; with `--check-exposure` DNS and Shodan | Endpoint checks plus findings in one report. `--fail-on` exits 3 at that priority or above. |
| `show REPORT` | None | Prints a saved report. `--all` lists every finding in full. |
| `vex REPORT --out FILE` | None | Exports one service's findings and decisions as a CycloneDX 1.6 VEX document. |
| `discover --zone Z --records FILE` | None | Compares a Route 53 or Cloudflare DNS export with the inventory to find hosts nobody tracks. |
| `surface [--inventory FILE] --zone Z --address auto` | crt.sh, Cert Spotter, Cloudflare/Google DNS, Shodan InternetDB | Attack surface from public sources, without SBOMs. `audit` and `watch` take `--surface` to include it. |
| `watch INVENTORY --state DIR` | As audit, plus your alert channel | A scheduled run that alerts only on change. |

`audit`, `report` and `surface` take `--sarif FILE` to write the same results as SARIF 2.1.0 (see [GitHub Actions and code scanning](#github-actions-and-code-scanning)).

`audit` and `watch` take `--vantage internal|external` to record where the run came from. `--refresh-sbom` regenerates SBOMs before an audit; `watch` regenerates them by default (`--no-refresh-sbom` turns that off).

For a release gate, combine `--require-complete` with a severity threshold:

```sh
python3 ledger.py audit --inventory local/inventory.json --sync --require-complete --fail-on high
```

With this configuration, exit 0 means the run recorded complete evidence and no blocking finding. Exit 3 indicates a blocking priority. Exit 4 takes precedence when the report has coverage gaps, pending findings, or unknown endpoint or exposure checks. Saved reports remain available for inspection. The completeness option also works with offline `report` and scheduled `watch`. A URL-only service records a missing-SBOM gap, so strict dependency coverage requires an SBOM.

## Verify which release is running

The build pipeline records the immutable release ID and the SHA-256 of its CycloneDX SBOM. The deployment system supplies a separate runtime observation. For Docker, use the platform-specific image **config ID** for both records. A tag or a registry manifest digest identifies something different. Keep both records in a trusted artifact store. Ledger checks their consistency and freshness and relies on those producers for authenticity.

```sh
# In the build pipeline, using the image ID that produced checkout.cdx.json
python3 ledger.py bind --release-id "$IMAGE_CONFIG_ID" --sbom local/checkout.cdx.json --out local/build.json

# On the Docker host running this workload
python3 ledger.py capture --service checkout --environment production --container checkout --out local/runtime.json
```

In the inventory, add the following fields to the service named `checkout`. Paths are relative to the inventory.

```json
{"sbom":"checkout.cdx.json","deployment":{"environment":"production","build":"build.json","runtime":"runtime.json"}}
```

Other deployment systems can export a runtime JSON object with `service`, `environment`, `release_id` and a timezone-qualified `observed_at` timestamp. Use an immutable build identifier on both sides. Keep runtime observations within 24 hours. A Docker capture describes the selected running container at the recorded time. Track replicas separately when their rollouts can diverge.

Use `report --previous` or `watch` to compare releases. A continuing advisory on a different version produces one change with the previous and current versions. Matching advisory aliases, multiple installed versions, and distribution releases are accounted for. Disappearance with complete advisory and matched runtime evidence is reported as **absent from deployed release**. Without deployment tracking the result says **absent from SBOM**. A missing lookup, incomplete SBOM, or mismatched release keeps the decision pending for the next comparison. Previously open findings awaiting verification retain their CI gate priority. A configured deployment verification failure counts as high priority for `--fail-on`. Automatic refresh preserves SBOMs bound to builds.

## How priorities are decided

The first rule that applies wins.

| Evidence | Internet-facing | Not internet-facing |
| --- | --- | --- |
| Malicious package (OSV `MAL-` or GitHub malware advisory, CWE-506) | urgent | urgent |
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

## Malicious packages

OSV publishes the OpenSSF malicious-packages feed as `MAL-` records, and GitHub publishes malware advisories with weakness CWE-506 (embedded malicious code). Either one makes a finding urgent regardless of exposure, merges with the other into one finding per package, and puts "REMOVE" at the top of the fix plan. A malicious package means code you did not write ran at install or run time: remove the version, rebuild from a clean state, and rotate the credentials that the build or service could reach. An acceptance does not cover a malicious finding unless it says `"covers_malicious": true` (for example a research fixture).

## Attack surface

`ledger.py surface` (or `--surface` on `audit` and `watch`) answers two questions from public data only:

1. **Which hostnames exist under my domains?** Certificate transparency logs (crt.sh and Cert Spotter; either one is enough, and both are tried) list every name a public certificate was issued for. Each name is resolved through public DNS. A name that resolves publicly but is in no inventory entry is a review finding; one that resolves to a private address is low ("internal names in public DNS"). Names that no longer resolve are listed as historical.
2. **Which ports has the internet seen open on my addresses?** Shodan InternetDB reports the ports Shodan's own scanners observed on each address behind those names, plus any `addresses` you list. `auto` means this machine's public address, read from Cloudflare's trace page; behind a VPN that is the VPN's address. A port that no inventory URL explains is a finding. Its priority depends on the service:

| Ports | Priority |
| --- | --- |
| Usually unauthenticated or directly exploitable: Telnet, SMB, Docker API, Redis, MongoDB, Elasticsearch, Memcached, etcd, CouchDB, Kubelet, Cisco Smart Install | urgent |
| Remote administration, databases and device management: SSH, RDP, VNC, FTP, SNMP, MySQL, PostgreSQL, SQL Server, Kubernetes API, TR-069 and others | high |
| Anything else | review |

Shodan's observations can be days or weeks old, so a finding says "Shodan reported", not "is open". Addresses Shodan tags as CDN, VPN, proxy or Tor, or that serve hostnames from three or more other domains, are treated as shared and raise no port findings: their ports describe the provider, not you. An address Shodan tags as compromised or malware is urgent. Accept an intended port with `{"service": "*", "id": "port/22", ...}` (the service is the address, or `*` for any), and an intended hostname with `"id": "untracked"`. Certificate-log or lookup failures are coverage gaps, so `--require-complete` exits 4 when the surface could not be checked. Use it for domains and addresses you own.

## Accepted risks and VEX

```json
"accepted": [
  {"service": "home-page", "id": "hsts", "reason": "GitHub Pages cannot send an HSTS header",
   "by": "web-team", "expires": "2027-05-31"},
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

## Time to fix

Each finding records `first_seen` and `priority_since`. They carry across runs through the same matching as release tracking, so an upgrade that is still affected keeps its original age. A finding's deadline counts from when it reached its current priority: urgent 7 days, high 30, review 90 and low none, unless the inventory sets `deadlines`. Failing endpoint, exposure and surface checks keep a `since` date and the same deadlines. Reports show the age, the due date and how many days an item is overdue. Urgent and high items produce a notice, and so an alert, once when they pass their deadline. Review and low items are counted but not alerted.

When a finding disappears with complete evidence, the change shows how long it was open. `watch` appends each fix to `fixes.jsonl` in the state directory and reports the number fixed and the median days to fix per priority over the last 365 days. A run needs `--previous` (or `watch`'s saved state) to know earlier dates; without one, every finding starts today.

## Watching and alerts

```sh
# every morning at 07:00 (crontab)
0 7 * * * cd /path/to/ledger && TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=... \
  python3 ledger.py watch local/inventory.json --state local/state --check-exposure --telegram
```

The first run sends a baseline including unaccepted endpoint and exposure checks at the alert threshold, with separate counts for check priorities. Later runs send a message only for new or raised findings at `--alert-on` priority or above (default high), resolved ones, endpoint and exposure state changes, and notices such as expiring acceptances. Each notice is sent once.

- Webhooks: `--webhook URL` or `EXPOSURE_LEDGER_WEBHOOK`, with `--webhook-format generic|slack|discord`.
- If the alert cannot be delivered, the state is not advanced, so the next run tries again.
- If the advisory feeds fail, the last good findings are kept, endpoint results still update, and the outage is reported once.
- `--state DIR` keeps `latest.json`, the last `--keep` reports (default 30) and the notices already sent. A lock prevents overlapping runs.

To prove external reachability, run the same inventory from outside your network, for example a scheduled GitHub Actions job with `--vantage external`.

## GitHub Actions and code scanning

The repository is a composite action. It sets up Python, runs `audit` on your inventory and writes SARIF and a JSON report. Upload the SARIF with GitHub's own action:

```yaml
name: Exposure Ledger
on:
  push:
    branches: [main]
  schedule:
    - cron: "17 6 * * *"   # daily, so new advisories show up without a code change
  workflow_dispatch:

permissions:
  contents: read
  security-events: write   # upload-sarif

jobs:
  ledger:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - id: ledger
        uses: PushDream/exposure-ledger@main   # pin a release tag or commit SHA once there is one
        with:
          inventory: deploy/inventory.json
          check-exposure: "true"   # the hosted runner is an external vantage
          fail-on: urgent
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && hashFiles('exposure-ledger.sarif') != ''
        with:
          sarif_file: exposure-ledger.sarif
          category: exposure-ledger
```

| Input | Default | Meaning |
| --- | --- | --- |
| `inventory` | required | Inventory file, relative to the repository root |
| `sarif`, `report` | `exposure-ledger.sarif`, `exposure-ledger.json` | Output paths |
| `evidence` | empty | Saved `sync` evidence; empty fetches OSV, CISA KEV and FIRST EPSS |
| `previous` | empty | An earlier JSON report, for changes and first-seen dates |
| `check-exposure`, `surface` | `false` | Add the exposure check (as an external vantage) or the attack-surface check |
| `fail-on`, `require-complete` | empty, `false` | Exit 3 at that priority, exit 4 for incomplete evidence |
| `python-version` | `3.12` | Python to set up |

How the SARIF reads:

- Each open finding is a result whose rule is the advisory. Level follows the ledger's priority: urgent and high are errors, review is a warning, low is a note. The rule's `security-severity`, which GitHub shows as the alert severity, comes from the highest priority the advisory reached.
- Results point at the service's line in the inventory, because that is where the service and its exposure are declared.
- The fingerprint is the service, the package without its version, and the advisory, so an upgrade that is still affected keeps the same alert, and the alert closes when the finding is gone.
- Accepted findings and checks are included with a suppression that carries the reason, who decided and the review date.
- Failing endpoint, exposure and attack-surface checks are results too. Coverage gaps become run notifications rather than silent passes.

GitHub code scanning is free for public repositories and needs GitHub Advanced Security for private ones; other SARIF readers work either way. The action does not install Trivy or Syft. Commit the SBOMs your build produces and name them with `sbom`, or install a generator yourself in an earlier step and pin it to a commit SHA.

## Coverage

- **Language packages:** npm, PyPI, Maven, Go, NuGet, RubyGems, Cargo, Composer, Hex, Pub and Swift. Package URL qualifiers such as `?type=jar` are accepted.
- **Linux distributions:** Debian, Ubuntu, Alpine, Wolfi and Chainguard packages, looked up by source package (and release, where the distribution has releases), and Rocky Linux and AlmaLinux packages, looked up by installed RPM and major release. Trivy and Syft SBOMs both work.
  - RPM versions are ordered with rpm's own rules, including epochs, `~` and `^`. Rocky and Alma advisories carry Red Hat's rating in their title ("Important: openssl security update"), which sets the severity when there is no CVSS score.
  - Those advisories list binary RPMs, so a fix in one source package shows once per installed RPM (glibc, glibc-common, glibc-minimal-langpack); one `dnf upgrade` clears them together.
  - A Wolfi or Chainguard image that has only an origin package's subpackages is checked against advisories that apply to subpackages. Chainguard marks the others as affecting the origin package only.
- **Not covered:** Red Hat Enterprise Linux (OSV files its advisories by product stream, which an SBOM does not record), Amazon Linux, SUSE, CocoaPods, Conan and GitHub Actions. These appear in the report as a single coverage line per reason, with examples, instead of silently passing.

The dependency path shows one shortest declared route from the SBOM root when the graph supplies one.

Coverage messages identify missing lookups and stale timestamps. The freshness windows are seven days for the evidence fetch and thirty days for the SBOM and the KEV catalog. Comparisons match findings by any shared identifier, so a CVE assigned later to a GitHub advisory is not reported as new. An incomplete comparison retains the last affected package versions in the saved report until a later run can establish the outcome.

## What leaves your machine

| Step | Sent to | What |
| --- | --- | --- |
| `sync`, `--sync` | OSV (Google) | Package names and versions; private package names can disclose internal dependencies |
| `sync`, `--sync` | FIRST | CVE identifiers found for your packages |
| `sync`, `--sync` | GitHub | A download of CISA's KEV catalog; nothing about you |
| `--check-exposure` | Cloudflare or Google DNS | Endpoint hostnames |
| `--check-exposure` | Shodan InternetDB | Public IP addresses of your endpoints |
| `audit`, `watch` | Your endpoints | HEAD with a GET fallback for 405 or 501. Browser audits and `audit --inspect-page` use one GET per URL. |
| `watch` | Telegram or your webhook | Alert text |
| `sbom` with `image` | The image's registry | Image pulls |
| `surface`, `--surface` | crt.sh and Cert Spotter | Your zone names |
| `surface`, `--surface` | Cloudflare or Google DNS | Hostnames found in certificate logs |
| `surface`, `--surface` | Shodan InternetDB | The public addresses behind those names, and addresses you list |
| `--address auto` | Cloudflare | One request to its trace page, which reveals this machine's public address to Cloudflare |

Provider specifications: [OSV](https://google.github.io/osv.dev/post-v1-query/), [CISA KEV](https://github.com/cisagov/kev-data), [FIRST EPSS](https://www.first.org/epss/api), [CycloneDX](https://cyclonedx.org/docs/1.6/json/), [Shodan InternetDB](https://internetdb.shodan.io/docs).

## Reproduce the benchmarks

```sh
python3 benchmarks/patch_decisions.py
python3 benchmarks/compare_osv.py --scanner /path/to/osv-scanner
```

The first command runs ten offline release sequences with declared expected findings, transitions, fix targets and resolution alerts, plus three regression cases covering strict CI exits, version-scoped waivers during missing lookups, and first-run alerts. They cover an incomplete patch, a reintroduced vulnerability, missing advisory evidence, incomplete inventory, a pending rollout, and a stale runtime observation. The missing-lookup case contains two known affected findings whose status cannot be refreshed. They remain pending.

The second command queries live OSV data with Ledger and OSV-Scanner and compares per-package advisory IDs using the same CycloneDX inputs. The recorded run with OSV-Scanner 2.7.1 agreed on all 27 package-version/advisory matches across eight package versions in npm, PyPI, Maven and Cargo, including one version with zero matches. Both tools consume OSV data. Agreement measures ingestion and matching on this sample. Updated advisories may change the count. [Recorded results](benchmarks/osv-comparison.json)

## License

Apache License 2.0. See [LICENSE](LICENSE). To report a security problem in the ledger itself, see [SECURITY.md](SECURITY.md).
