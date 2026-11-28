"""Severity, exploitation likelihood, fixed versions and the priority rules.

Every priority comes with a one-line reason so a reader can check the rule that produced it.
"""
from functools import cmp_to_key
import math
import re

LEVELS = ["urgent", "high", "review", "low"]
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "unknown": -1}
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
EPSS_RAISE = 0.10  # a 10% chance of exploitation within 30 days raises a finding one level

_AV = dict(N=0.85, A=0.62, L=0.55, P=0.2)
_AC = dict(L=0.77, H=0.44)
_UI = dict(N=0.85, R=0.62)
_CIA = dict(H=0.56, L=0.22, N=0.0)
_LABELS = {"critical": "critical", "high": "high", "important": "high", "moderate": "medium",
           "medium": "medium", "low": "low", "negligible": "low", "unimportant": "low", "none": "none"}


def _roundup(value):
    whole = round(value * 100000)
    return whole / 100000.0 if whole % 10000 == 0 else (math.floor(whole / 10000) + 1) / 10.0


def cvss3(vector):
    """CVSS 3.0/3.1 base score from a vector string, or None if it is not a complete v3 vector."""
    if not isinstance(vector, str) or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        pr = {"N": 0.85, "L": 0.68 if scope == "C" else 0.62, "H": 0.5 if scope == "C" else 0.27}[metrics["PR"]]
        iss = 1 - math.prod(1 - _CIA[metrics[k]] for k in "CIA")
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        exploitability = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr * _UI[metrics["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((impact + exploitability) * (1 if scope == "U" else 1.08), 10))


def band(score):
    return ("none" if score == 0 else "low" if score < 4 else "medium" if score < 7
            else "high" if score < 9 else "critical")


def severity(record):
    """(label, CVSS score or None, vector or None) for one advisory record."""
    items = [i for i in record.get("severity") or [] if isinstance(i, dict)]
    best = None
    for item in items:
        score = cvss3(item.get("score")) if item.get("type") == "CVSS_V3" else None
        if score is not None and (best is None or score > best[0]):
            best = (score, item["score"])
    if best:
        return band(best[0]), best[0], best[1]
    labels = [record.get("database_severity"), *(i.get("score") for i in items if i.get("type") == "Ubuntu")]
    for value in labels:
        if isinstance(value, str) and value.lower() in _LABELS:
            return _LABELS[value.lower()], None, None
    v4 = next((i.get("score") for i in items if i.get("type") == "CVSS_V4"), None)
    return "unknown", None, v4


def cves(record):
    ids = [record.get("id") or "", *(record.get("aliases") or []), *(record.get("upstream") or [])]
    return {m.upper() for value in ids if isinstance(value, str) for m in CVE.findall(value)}


def _ids(record):
    return {record["id"].upper(), *(a.upper() for a in record.get("aliases") or []),
            *(u.upper() for u in record.get("upstream") or []), *cves(record)}


def group(records):
    """Merge advisories that describe the same vulnerability (shared IDs, aliases or CVEs).

    Returns (records, ids, related) per vulnerability. A notice that bundles several CVEs, such as
    a Debian DSA, is not used to merge them: when per-CVE records cover all of its CVEs it is listed
    as related to each, otherwise it stands alone.
    """
    singles = [r for r in records if len(cves(r)) <= 1]
    bundles = [r for r in records if len(cves(r)) > 1]
    parent = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for record in singles:
        root = find(record["id"].upper())
        for value in _ids(record):
            parent[find(value)] = root
    malicious = [r for r in singles if r.get("malicious")]
    for record in malicious[1:]:  # OSV MAL- and GitHub malware advisories describe one compromise
        parent[find(record["id"].upper())] = find(malicious[0]["id"].upper())
    groups = {}
    for record in singles:
        groups.setdefault(find(record["id"].upper()), []).append(record)
    result = []
    for members in groups.values():
        result.append((members, set().union(*map(_ids, members)), []))
    covered = set().union(*(ids for _, ids, _ in result)) if result else set()
    for bundle in bundles:
        if cves(bundle) <= covered:
            for _, ids, related in result:
                if ids & cves(bundle):
                    related.append(bundle["id"])
        else:
            result.append(([bundle], _ids(bundle), []))
    return sorted(result, key=lambda g: sorted(r["id"] for r in g[0]))


# Version ordering. Exact for Debian/Ubuntu (dpkg rules) and RPM (rpmvercmp); a careful heuristic elsewhere.
_PRE = {"dev": 0, "snapshot": 0, "alpha": 1, "beta": 2, "milestone": 3, "pre": 4, "preview": 4, "rc": 5, "cr": 5}
_PRE_LETTERS = {"a": 1, "b": 2, "m": 3, "c": 5}
_FINAL = {"final", "ga", "release", "stable"}
_END = (1, 0)


def _tokens(value, scheme):
    value = value.strip().lower()
    value = re.sub(r"^v(?=\d)", "", value)
    if scheme not in {"pypi", "maven", "alpine"}:
        value = value.split("+", 1)[0]  # semantic-version build metadata does not order
    tokens = []
    for token in re.findall(r"\d+|[a-z]+", value):
        if token.isdigit():
            tokens.append((3, int(token)))
        elif token in _FINAL:
            continue
        elif token in _PRE:
            tokens.append((0, _PRE[token]))
        elif scheme in {"pypi", "maven"} and token in _PRE_LETTERS:
            tokens.append((0, _PRE_LETTERS[token]))
        else:
            tokens.append((2, token))  # post-release words and letter suffixes such as 1.1.1w
    release = 0
    while release < len(tokens) and tokens[release][0] == 3:
        release += 1
    head = tokens[:release]
    while head and head[-1] == (3, 0):
        head.pop()  # 1.0, 1.0.0 and 1.0.0-rc1's release part compare alike
    return head + tokens[release:]


def _order(char):
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    if char == "~":
        return -1
    return ord(char) + 256 if char else 0


def _verrevcmp(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        first = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i, j = i + 1, j + 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            first = first or ord(a[i]) - ord(b[j])
            i, j = i + 1, j + 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return first
    return 0


def _dpkg(a, b):
    def split(value):
        epoch = 0
        if ":" in value and value.split(":", 1)[0].isdigit():
            head, value = value.split(":", 1)
            epoch = int(head)
        upstream, _, revision = value.rpartition("-") if "-" in value else (value, "", "0")
        return epoch, upstream, revision

    (ea, ua, ra), (eb, ub, rb) = split(a), split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


def _alnum(char):
    return char.isascii() and char.isalnum()


def _rpmvercmp(a, b):
    """rpm's segment comparison: digits beat letters, ~ sorts before anything, ^ after the end."""
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not _alnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < len(b) and not _alnum(b[j]) and b[j] not in "~^":
            j += 1
        x, y = a[i:i + 1], b[j:j + 1]
        if "~" in (x, y):
            if x != y:
                return -1 if x == "~" else 1
            i, j = i + 1, j + 1
            continue
        if "^" in (x, y):
            if not x or not y:
                return -1 if not x else 1
            if x != y:
                return 1 if y == "^" else -1
            i, j = i + 1, j + 1
            continue
        if not x or not y:
            break
        numeric = x.isdigit()
        same = str.isdigit if numeric else str.isalpha
        start_a, start_b = i, j
        while i < len(a) and a[i].isascii() and same(a[i]):
            i += 1
        while j < len(b) and b[j].isascii() and same(b[j]):
            j += 1
        left, right = a[start_a:i], b[start_b:j]
        if not right:  # segments of different kinds: a number is newer than letters
            return 1 if numeric else -1
        if numeric:
            left, right = left.lstrip("0"), right.lstrip("0")
            if len(left) != len(right):
                return 1 if len(left) > len(right) else -1
        if left != right:
            return 1 if left > right else -1
    if i >= len(a) and j >= len(b):
        return 0
    return 1 if i < len(a) else -1


def _rpm(a, b):
    """Compare epoch:version-release. A missing epoch is 0; a release is compared only when both have one."""
    def split(value):
        epoch, _, rest = value.partition(":") if ":" in value else ("0", "", value)
        version, _, release = rest.rpartition("-") if "-" in rest else (rest, "", "")
        return int(epoch) if epoch.isdigit() else 0, version, release

    (ea, va, ra), (eb, vb, rb) = split(a), split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _rpmvercmp(va, vb) or (_rpmvercmp(ra, rb) if ra and rb else 0)


_SEMVER = re.compile(r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                     r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?")


def _semver_key(value):
    match = _SEMVER.fullmatch(value)
    if not match:
        return None
    prerelease = match[4]
    identifiers = tuple((0, int(part)) if part.isdigit() else (1, part)
                        for part in prerelease.split(".")) if prerelease else ()
    return (int(match[1]), int(match[2]), int(match[3]), prerelease is None, identifiers)


def compare(a, b, scheme=""):
    if scheme in {"debian", "rpm"}:
        result = (_dpkg if scheme == "debian" else _rpm)(a, b)
        return (result > 0) - (result < 0)
    if scheme in {"semver", "npm", "golang", "cargo", "swift"}:
        left, right = _semver_key(a), _semver_key(b)
        if left is not None and right is not None:
            return (left > right) - (left < right)
    ta, tb = _tokens(a, scheme), _tokens(b, scheme)
    for index in range(max(len(ta), len(tb))):
        x = ta[index] if index < len(ta) else _END
        y = tb[index] if index < len(tb) else _END
        if x != y:
            return -1 if x < y else 1
    return 0


def highest(values, scheme):
    values = [v for v in values if v]
    return max(values, key=cmp_to_key(lambda a, b: compare(a, b, scheme))) if values else None


def fixed_version(affected, installed, scheme):
    """First published fix boundary outside all affected ranges for this package."""
    record = {"affected": affected}
    return next((v for v in upgrade_candidates([record], installed, scheme)
                 if clears_record(record, v, scheme)), None)


def upgrade_candidates(records, installed, scheme):
    """Consider published fix boundaries above the installed version, including later re-fixes."""
    candidates = {event["fixed"] for record in records for entry in record.get("affected", [])
                  for span in entry.get("ranges", []) if span["type"] in ("ECOSYSTEM", "SEMVER")
                  for event in span["events"] if event.get("fixed")}
    newer = sorted(v for v in candidates if compare(v, installed, scheme) > 0)
    return sorted(newer, key=cmp_to_key(lambda a, b: compare(a, b, scheme)))


def outside_range(span, target, scheme):
    """Evaluate a release against the OSV event timeline. Unknown range types cannot clear it."""
    if span.get("type") not in ("SEMVER", "ECOSYSTEM"):
        return False
    if span["type"] == "SEMVER":
        scheme = "semver"
    events = span.get("events") or []
    if not any("introduced" in e for e in events):
        return False
    limits = [e["limit"] for e in events if "limit" in e]
    if limits and all(v != "*" and compare(target, v, scheme) >= 0 for v in limits):
        return True
    # The feed may supply unordered events. The latest applicable change determines the state.
    transitions = []
    for event in events:
        if len(event) != 1:
            return False
        kind, version = next(iter(event.items()))
        if kind == "limit":
            continue
        if kind not in {"introduced", "fixed", "last_affected"}:
            return False
        order = compare(target, version, scheme)
        if kind == "introduced" and version == "0":
            continue  # initial state before all versioned transitions
        if order > 0 or (order == 0 and kind != "last_affected"):
            transitions.append((version, kind))
    if not transitions:
        return not any(e.get("introduced") == "0" for e in events)
    last = highest([v for v, _ in transitions], scheme)
    return all(kind != "introduced" for v, kind in transitions if compare(v, last, scheme) == 0)


def clears_record(record, target, scheme):
    entries = record.get("affected") or []
    for entry in entries:
        if any(compare(target, v, scheme) == 0 for v in entry.get("versions", [])):
            return False
        ranges = entry.get("ranges") or []
        if not ranges or not all(outside_range(span, target, scheme) for span in ranges):
            return False
    return bool(entries)


def percent(value):
    return ">99%" if value >= 0.995 else f"{value:.0%}"


MALICIOUS_REASON = ("malicious package (OpenSSF/OSV or GitHub malware advisory): remove it and treat "
                    "systems that installed it as compromised")


def rank(sev, public, epss=None, kev=False, cvss=None, distro_unimportant=False, malicious=False):
    """(priority, reason). A malicious package decides first, then KEV, then the distribution's own
    triage, then severity and exposure, raised by EPSS."""
    where = "internet-facing" if public else "not internet-facing"
    if malicious:
        return "urgent", MALICIOUS_REASON
    if kev:
        return ("urgent", "known exploited (CISA KEV) on an internet-facing service") if public else \
               ("high", "known exploited (CISA KEV), not internet-facing")
    if distro_unimportant:
        return "low", f"{sev} severity upstream, but Debian rates it unimportant for its packages"
    serious = sev in ("critical", "high")
    if public:
        level = "high" if serious else "low" if sev in ("low", "none") else "review"
    else:
        level = "review" if serious else "low"
    detail = f"{sev} severity" + (f" (CVSS {cvss:g})" if cvss is not None else "")
    reason = f"{detail}, {where}"
    if epss is not None and epss >= EPSS_RAISE:
        reason += f"; EPSS {percent(epss)} chance of exploitation within 30 days"
        if level in ("review", "low"):
            level = LEVELS[LEVELS.index(level) - 1]
    return level, reason
