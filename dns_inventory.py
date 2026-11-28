"""Compare owner-supplied DNS record exports with configured web endpoints."""
import re
from urllib.parse import urlsplit

from endpoint import endpoint_url


def hostname(value):
    value = value.lower().removesuffix(".")
    if len(value) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                    for label in value.split(".")):
        raise ValueError(f"invalid DNS hostname: {value!r}")
    return value


def discover(export, zone, services):
    zone = hostname(zone)
    if isinstance(export, dict) and "ResourceRecordSets" in export:
        records = export["ResourceRecordSets"]
        provider = "Route 53"
        name_key, type_key = "Name", "Type"
        if export.get("IsTruncated") or export.get("NextToken"):
            raise ValueError("supply the entire Route 53 export")
    elif isinstance(export, dict) and "result" in export and export.get("success") is True:
        records = export["result"]
        provider = "Cloudflare"
        name_key, type_key = "name", "type"
        info = export.get("result_info", {})
        if info.get("total_pages", 1) > 1 or info.get("total_count", len(records)) > len(records):
            raise ValueError("supply a complete single-page Cloudflare export")
    else:
        raise ValueError("expected Route 53 ResourceRecordSets or a Cloudflare list-records response")
    if not isinstance(records, list):
        raise ValueError("expected a list of DNS records")
    hosts = {}
    for row in records:
        kind = row[type_key].upper()
        if kind not in {"A", "AAAA", "CNAME"}:
            continue
        name = row[name_key].lower().removesuffix(".").replace(r"\052.", "*.", 1)
        if name != zone and not name.endswith("." + zone):
            continue
        if not name.startswith("*.") and "_" in name:
            continue  # DNS service labels are not web endpoint hostnames.
        hostname(name.removeprefix("*."))
        hosts.setdefault(name, set()).add(kind)
    tracked = {}
    for service in services:
        if service.get("url"):
            host = urlsplit(endpoint_url(service["url"])).hostname.rstrip(".")
            if host == zone or host.endswith("." + zone):
                tracked.setdefault(host, set()).add(service["name"])
    rows = []
    for name in sorted(hosts.keys() | tracked.keys()):
        if name.startswith("*."):
            status = "wildcard"
        elif name not in hosts:
            status = "configured only"
        else:
            status = "tracked" if name in tracked else "DNS only"
        rows.append(dict(host=name, status=status, record_types=sorted(hosts.get(name, ())),
                         services=sorted(tracked.get(name, ()))))
    return dict(format="exposure-dns/1", zone=zone, provider=provider, hosts=rows)
