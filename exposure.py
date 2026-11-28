"""Evidence for whether a service is reachable from the internet, compared with its label.

Two passive sources and one active one:
- public DNS (DNS-over-HTTPS at Cloudflare, falling back to Google) shows which addresses the
  internet resolves the hostname to;
- Shodan's free InternetDB shows which ports Shodan's own scanners have recently found open on
  those addresses (nothing is scanned by this tool);
- an external HTTP response from a globally routable peer confirms endpoint reachability.
"""
import ipaddress
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from endpoint import check

RESOLVERS = [("Cloudflare", "https://cloudflare-dns.com/dns-query?name={}&type={}"),
             ("Google", "https://dns.google/resolve?name={}&type={}")]
INTERNETDB = "https://internetdb.shodan.io/{}"
MAX_ADDRESSES = 4


def resolve(host, fetch):
    errors = []
    for name, template in RESOLVERS:
        try:
            addresses = []
            for rtype, code in (("A", 1), ("AAAA", 28)):
                data = fetch(template.format(quote(host), rtype), headers={"Accept": "application/dns-json"})
                if data.get("Status") == 3:
                    return dict(resolver=name, status="nxdomain", addresses=[])
                if data.get("Status") != 0:
                    raise ValueError(f"DNS status {data.get('Status')}")
                addresses += [a["data"] for a in data.get("Answer") or [] if a.get("type") == code]
            return dict(resolver=name, status="resolved" if addresses else "no address",
                        addresses=sorted(set(addresses)))
        except (OSError, ValueError, KeyError, TypeError) as err:
            if isinstance(err, HTTPError):
                err.close()
            errors.append(f"{name}: {err}")
    return dict(resolver=None, status="error", addresses=[], error="; ".join(errors))


def scan_data(address, fetch):
    try:
        data = fetch(INTERNETDB.format(address))
        return dict(ports=sorted(p for p in data.get("ports") or [] if isinstance(p, int)))
    except HTTPError as err:
        err.close()
        if err.code == 404:
            return dict(ports=[], note="no data")
        return dict(error=f"HTTP {err.code}")
    except (OSError, ValueError, TypeError) as err:
        return dict(error=str(err))


def public_peer(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast


def probe(url, fetch):
    parts = urlsplit(url)
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        ipaddress.ip_address(host)
        dns = dict(resolver=None, status="ip literal", addresses=[host])
    except ValueError:
        dns = resolve(host.rstrip("."), fetch)
    public = [a for a in dns["addresses"] if public_peer(a)]
    scans = {a: scan_data(a, fetch) for a in public[:MAX_ADDRESSES]}
    open_on = [a for a, s in scans.items() if port in s.get("ports", [])]
    if public:
        state = "publicly resolvable"
        evidence = f"Public address configured: {host}" if dns["status"] == "ip literal" else (
            f"Public DNS resolves {host} to {', '.join(public)}")
        if open_on:
            evidence += f". Shodan previously observed port {port} on address(es) {', '.join(open_on)}."
    elif dns["status"] in ("resolved", "ip literal", "no address"):
        state = "not public"
        evidence = f"{host} resolves only to non-public addresses" if dns["addresses"] else \
                   f"public DNS has no address for {host}"
    elif dns["status"] == "nxdomain":
        state = "not public"
        evidence = f"public DNS does not know {host}"
    else:
        state = "unknown"
        evidence = f"public DNS lookup failed: {dns.get('error', 'no answer')}"
    return dict(host=host, port=port, dns=dns, internet_scan=scans, state=state, evidence=evidence)


_MISMATCH = {
    ("private", "internet-reachable"): ("urgent", "Labelled private but reachable from the internet",
                                         "Restrict access (firewall or allow-list) or relabel the service as public."),
    ("private", "publicly resolvable"): ("high", "Labelled private but public DNS points to a public address",
                                          "Confirm the address is firewalled, or remove the public DNS record."),
    ("unknown", "internet-reachable"): ("review", "Reachable from the internet; exposure label is unknown",
                                         "Set the service's exposure to public."),
    ("unknown", "publicly resolvable"): ("review", "Publicly resolvable; exposure label is unknown",
                                          "Confirm whether the service is internet-facing and label it."),
    ("public", "not public"): ("review", "Labelled public but not publicly resolvable",
                                "Check the label; it may be stale."),
}


def assess(declared, probed=None, observation=None):
    evidence, state = [], probed["state"] if probed else "unknown"
    if probed:
        evidence.append(probed["evidence"])
    if observation and observation.get("vantage") == "external" and observation.get("http_status") is not None:
        peer = observation.get("peer")
        if peer and public_peer(peer):
            state = "internet-reachable"
            evidence.insert(0, f"External HTTP {observation['http_status']} response from public peer {peer}")
        else:
            evidence.insert(0, "External request had no globally routable peer to confirm public reachability")
    if (declared, state) in _MISMATCH:
        priority, detail, action = _MISMATCH[(declared, state)]
        result = check("fail", detail, priority, action)
    elif state == "unknown":
        result = check("unknown", "Exposure could not be verified")
    else:
        result = check("pass", f"Label {declared} matches the evidence ({state})")
    effective = "public" if declared == "public" or state == "internet-reachable" else declared
    return dict(declared=declared, observed=state, effective=effective, evidence=evidence, check=result,
                probe=probed)


def unverified(declared):
    return dict(declared=declared, observed="unknown", effective=declared, probe=None,
                evidence=[],
                check=check("unknown", "Exposure not verified: no endpoint URL"))


def compare(previous, current):
    rows = []
    for service in sorted(previous.keys() | current.keys()):
        before = (previous.get(service) or {}).get("observed")
        after = (current.get(service) or {}).get("observed")
        if before != after and (before or after):
            rows.append(dict(service=service, before=before or "not checked", after=after or "not checked"))
    return rows
