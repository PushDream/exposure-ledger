"""Attack surface from public sources, compared with the inventory.

Nothing here connects to your hosts. Hostnames come from public certificate transparency logs
(crt.sh and Cert Spotter), addresses from public DNS over HTTPS, and open ports from Shodan
InternetDB, which reports what Shodan's own scanners saw at some earlier time.
"""
import concurrent.futures
import datetime as dt
import ipaddress
import re
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from endpoint import check
import exposure

CRTSH = "https://crt.sh/?q={}&output=json&deduplicate=Y"
CERTSPOTTER = "https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true&expand=dns_names"
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
MAX_NAMES = 200
MAX_ADDRESSES = 50
CERTSPOTTER_PAGES = 5
FORMAT = "exposure-surface/1"
WEB = {80, 443}
# Services that are commonly unauthenticated or directly exploitable when reachable from the internet.
URGENT_PORTS = {23: "Telnet", 445: "SMB", 2375: "Docker API without TLS", 2379: "etcd", 4786: "Cisco Smart Install",
                5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached",
                27017: "MongoDB"}
# Remote administration, databases and device management that should not face the internet by default.
HIGH_PORTS = {21: "FTP", 22: "SSH", 111: "rpcbind", 135: "MS RPC", 139: "NetBIOS", 161: "SNMP", 389: "LDAP",
              873: "rsync", 1433: "SQL Server", 1521: "Oracle", 1883: "MQTT", 2049: "NFS", 3306: "MySQL",
              3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 6443: "Kubernetes API",
              7547: "TR-069 router management", 8086: "InfluxDB", 8291: "MikroTik Winbox", 10000: "Webmin"}
COMPROMISE_TAGS = {"compromised", "malware"}
SHARED_TAGS = {"cdn", "vpn", "proxy", "tor"}
SURFACE_ID = re.compile(r"port/\d+|untracked|tag/[a-z0-9-]+", re.I)
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?")


def clean(name):
    """(hostname, wildcard) or None for names outside DNS syntax."""
    name = name.strip().lower().rstrip(".")
    wildcard = name.startswith("*.")
    name = name.removeprefix("*.")
    if not name or len(name) > 253 or not all(_LABEL.fullmatch(label) for label in name.split(".")):
        return None
    return name, wildcard


def in_zone(name, zone):
    return name == zone or name.endswith("." + zone)


def _day(value):
    return str(value or "")[:10] or None


def _merge(names, name, wildcard, first, last, source):
    row = names.setdefault(name, dict(wildcard=False, first_seen=None, last_seen=None, sources=[]))
    row["wildcard"] |= wildcard
    if first and (not row["first_seen"] or first < row["first_seen"]):
        row["first_seen"] = first
    if last and (not row["last_seen"] or last > row["last_seen"]):
        row["last_seen"] = last
    if source not in row["sources"]:
        row["sources"].append(source)


def ct_names(zone, fetch):
    """Names in a zone from certificate transparency. Returns (names, sources that answered, errors)."""
    names, sources, errors = {}, [], []
    try:
        for entry in fetch(CRTSH.format(quote("%." + zone))):
            for raw in str(entry.get("name_value", "")).splitlines():
                parsed = clean(raw)
                if parsed and in_zone(parsed[0], zone):
                    _merge(names, *parsed, _day(entry.get("not_before")), _day(entry.get("not_after")), "crt.sh")
        sources.append("crt.sh")
    except (OSError, ValueError, TypeError, AttributeError) as err:
        if isinstance(err, HTTPError):
            err.close()
        errors.append(f"crt.sh: {err}")
    try:
        after = None
        for _ in range(CERTSPOTTER_PAGES):
            page = fetch(CERTSPOTTER.format(quote(zone)) + (f"&after={quote(after)}" if after else ""))
            for issuance in page:
                for raw in issuance.get("dns_names") or []:
                    parsed = clean(raw)
                    if parsed and in_zone(parsed[0], zone):
                        _merge(names, *parsed, _day(issuance.get("not_before")), _day(issuance.get("not_after")),
                               "Cert Spotter")
            if not page:
                break
            after = str(page[-1].get("id"))
        sources.append("Cert Spotter")
    except (OSError, ValueError, TypeError, AttributeError) as err:
        if isinstance(err, HTTPError):
            err.close()
        errors.append(f"Cert Spotter: {err}")
    return names, sources, errors


def internetdb(address, fetch):
    try:
        data = fetch(exposure.INTERNETDB.format(address))
        return dict(ports=sorted(p for p in data.get("ports") or [] if isinstance(p, int)),
                    tags=sorted(str(t).lower() for t in data.get("tags") or []),
                    hostnames=sorted(str(h).lower() for h in data.get("hostnames") or []))
    except HTTPError as err:
        err.close()
        if err.code == 404:
            return dict(ports=[], tags=[], hostnames=[], note="no data")
        return dict(error=f"HTTP {err.code}")
    except (OSError, ValueError, TypeError) as err:
        return dict(error=str(err))


def registrable(name):
    labels = name.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and len(labels[-2]) <= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def shared_reason(data, zones):
    tags = SHARED_TAGS.intersection(data.get("tags", []))
    if tags:
        return f"Shodan tags it {', '.join(sorted(tags))}"
    others = {registrable(h) for h in data.get("hostnames", []) if not any(in_zone(h, z) for z in zones)}
    if len(others) >= 3:
        return f"hostnames from {len(others)} other domains point to it"
    return None


def own_address(fetch_text):
    for line in fetch_text(TRACE).splitlines():
        if line.startswith("ip="):
            value = line[3:].strip()
            if exposure.public_peer(value):
                return value
    raise ValueError("could not determine this machine's public address")


def port_finding(address, port):
    if port in URGENT_PORTS:
        name, priority = URGENT_PORTS[port], "urgent"
    elif port in HIGH_PORTS:
        name, priority = HIGH_PORTS[port], "high"
    else:
        name, priority = "service", "review"
    item = check("fail", f"Shodan reported port {port} ({name}) open on {address}; no inventory entry expects it",
                 priority, "Close the port or restrict it to trusted addresses. If it is intended, record an "
                           "acceptance with a reason.")
    return dict(item, kind="unexpected port", id=f"port/{port}", target=address, port=port)


def collect(zones, addresses, services, fetch, fetch_text, max_names=MAX_NAMES, when=None):
    """Build the surface section. services: inventory entries (for tracked hosts and expected ports)."""
    when = when or dt.datetime.now(dt.timezone.utc)
    today = when.date().isoformat()
    zones = sorted({z.lower().rstrip(".") for z in zones})
    for zone in zones:
        if not clean(zone) or clean(zone)[1]:
            raise ValueError(f"invalid zone: {zone!r}")
    gaps, sources, names = [], {}, {}
    tracked, expected = {}, {}
    for service in services:
        if service.get("url"):
            parts = urlsplit(service["url"] if "://" in service["url"] else "https://" + service["url"])
            host = (parts.hostname or "").lower().rstrip(".")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            tracked.setdefault(host, []).append(service["name"])
            expected.setdefault(host, set()).update({port} | (WEB if port in WEB else set()))
    for zone in zones:
        found, answered, errors = ct_names(zone, fetch)
        sources[zone] = answered
        if not answered:
            gaps.append(f"Certificate logs unavailable for {zone}: {'; '.join(errors)}")
        elif errors:
            sources[zone + " errors"] = errors
        for name, row in found.items():
            names[name] = row
        for name in [zone, *(h for h in tracked if in_zone(h, zone))]:
            names.setdefault(name, dict(wildcard=False, first_seen=None, last_seen=None, sources=["inventory"]))
    resolvable = sorted(names, key=lambda n: (names[n]["last_seen"] or "", n), reverse=True)
    if len(resolvable) > max_names:
        gaps.append(f"{len(resolvable) - max_names} hostname(s) from certificate logs not resolved "
                    f"(limit {max_names}, most recent first)")
        resolvable = resolvable[:max_names]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        answers = dict(zip(resolvable, pool.map(lambda n: exposure.resolve(n, fetch), resolvable)))
    hosts, by_address, failed = [], {}, 0
    for name in sorted(names):
        row = names[name]
        dns = answers.get(name, dict(status="not resolved", addresses=[]))
        public = [a for a in dns["addresses"] if exposure.public_peer(a)]
        for address in public:
            by_address.setdefault(address, set()).add(name)
        failed += dns["status"] == "error"
        status = ("tracked" if name in tracked else "live" if dns["addresses"] else
                  "unresolved" if dns["status"] in ("error", "not resolved") else "historical")
        hosts.append(dict(host=name, status=status, wildcard=row["wildcard"], sources=row["sources"],
                          first_seen=row["first_seen"], last_seen=row["last_seen"],
                          current_certificate=bool(row["last_seen"] and row["last_seen"] >= today),
                          addresses=dns["addresses"], dns_status=dns["status"], services=tracked.get(name, [])))
    if failed:
        gaps.append(f"Public DNS lookup failed for {failed} hostname(s)")
    for value in addresses:
        if value == "auto":
            try:
                value = own_address(fetch_text)
            except (OSError, ValueError) as err:
                gaps.append(f"Could not determine this machine's public address: {err}")
                continue
            by_address.setdefault(value, set()).add("(this machine's public address)")
        elif exposure.public_peer(value):
            by_address.setdefault(value, set())
        else:
            raise ValueError(f"surface addresses must be public IP addresses or 'auto': {value!r}")
    ordered = sorted(by_address)
    if len(ordered) > MAX_ADDRESSES:
        gaps.append(f"{len(ordered) - MAX_ADDRESSES} address(es) not looked up (limit {MAX_ADDRESSES})")
        ordered = ordered[:MAX_ADDRESSES]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        scans = dict(zip(ordered, pool.map(lambda a: internetdb(a, fetch), ordered)))
    findings, rows = [], []
    for address in ordered:
        data, names_here = scans[address], sorted(by_address[address])
        if "error" in data:
            gaps.append(f"Shodan InternetDB lookup failed for {address}: {data['error']}")
        shared = shared_reason(data, zones) if "error" not in data else None
        wanted = set().union(*(expected.get(h, set()) for h in names_here)) if names_here else set()
        rows.append(dict(address=address, hosts=names_here, ports=data.get("ports", []), tags=data.get("tags", []),
                         shared=shared, looked_up="error" not in data, note=data.get("note") or data.get("error")))
        if shared:
            continue  # ports on a CDN, VPN exit or shared host describe the provider, not you
        for port in data.get("ports", []):
            if port not in wanted:
                findings.append(port_finding(address, port))
        for tag in COMPROMISE_TAGS.intersection(data.get("tags", [])):
            findings.append(dict(check("fail", f"Shodan tags {address} as {tag}", "urgent",
                                       "Investigate the host behind this address for compromise."),
                                 kind="flagged address", id=f"tag/{tag}", target=address, port=None))
    for host in hosts:
        if host["status"] != "live":
            continue
        if any(exposure.public_peer(a) for a in host["addresses"]):
            item = check("fail", f"{host['host']} is in certificate logs and resolves publicly, but no inventory "
                                 "entry tracks it", "review",
                         "Add it to the inventory, or remove its DNS record if it is no longer used.")
        else:
            item = check("fail", f"Public DNS resolves {host['host']} to a non-public address", "low",
                         "Internal names in public DNS reveal your network layout; consider split DNS.")
        findings.append(dict(item, kind="untracked host", id="untracked", target=host["host"], port=None))
    findings.sort(key=lambda f: (["urgent", "high", "review", "low"].index(f["priority"]), f["target"], f["id"]))
    return dict(format=FORMAT, generated=when.isoformat(), zones=zones, sources=sources, hosts=hosts,
                addresses=rows, findings=findings, gaps=gaps)


def compare(previous, current):
    """New and vanished live hosts and reported ports."""
    if not previous:
        return []
    rows = []

    def live(section):
        return {h["host"] for h in section.get("hosts", []) if h["status"] in ("live", "tracked")}

    def ports(section):
        return {(a["address"], p) for a in section.get("addresses", []) for p in a.get("ports", [])}

    before, after = live(previous), live(current)
    rows += [dict(kind="host", target=h, change="now resolves") for h in sorted(after - before)]
    rows += [dict(kind="host", target=h, change="no longer resolves") for h in sorted(before - after)]
    old_ports, new_ports = ports(previous), ports(current)
    looked_up = {a["address"] for a in current.get("addresses", []) if a.get("looked_up", True)}
    rows += [dict(kind="port", target=a, port=p, change="newly reported open") for a, p in sorted(new_ports - old_ports)]
    rows += [dict(kind="port", target=a, port=p, change="no longer reported") for a, p in sorted(old_ports - new_ports)
             if a in looked_up]
    return rows
