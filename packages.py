"""Turn CycloneDX components into advisory lookup keys.

A key is a package URL without qualifiers for language packages (pkg:npm/lodash@4.17.20).
Debian, Ubuntu, Alpine and Wolfi packages are keyed by their source package, because OSV
publishes those advisories against source packages; Debian, Ubuntu and Alpine keys also carry the
distribution release, which chooses the advisory set (pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12).
Rocky Linux and AlmaLinux advisories name binary RPMs, so those keys keep the installed RPM name,
its epoch and the major release (pkg:rpm/rocky/openssl-libs@1:3.0.7-27.el9?distro=rocky-9).
"""
import re
from urllib.parse import unquote  # noqa: F401  (also used by ledger)

# Package URL types that OSV resolves directly. Others (cocoapods, conan, github) return no data
# rather than an error, so treating them as assessed would report a false "no advisories".
LANGUAGE = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "nuget": "NuGet",
            "gem": "RubyGems", "cargo": "crates.io", "composer": "Packagist", "hex": "Hex",
            "pub": "Pub", "swift": "SwiftURL"}
OS_FAMILIES = {"deb": {"debian", "ubuntu"}, "apk": {"alpine", "wolfi", "chainguard"},
               "rpm": {"rocky", "alma", "almalinux"}}
FAMILY_NAMES = {"alma": "almalinux"}  # Trivy writes alma, Syft almalinux
ROLLING = {"wolfi": "Wolfi", "chainguard": "Chainguard"}  # no releases: one advisory set
RPM_ECOSYSTEMS = {"rocky": "Rocky Linux", "almalinux": "AlmaLinux"}
SUBPACKAGES = "installed=subpackages"  # a Wolfi origin package present only through its subpackages
UNCOVERED = {"redhat": "Red Hat packages are not covered: OSV files Red Hat advisories by product stream, "
                       "which an SBOM does not record"}
# Component types that describe software or files rather than installable packages.
NOT_PACKAGES = {"application", "operating-system", "container", "file", "platform", "device",
                "firmware", "machine-learning-model", "data", "cryptographic-asset"}
TRIVY = "aquasecurity:trivy:"


def parse(purl):
    match = re.fullmatch(r"pkg:/*([A-Za-z0-9.+-]+)/([^?#]+)(?:\?([^#]*))?(?:#.*)?", purl or "")
    if not match:
        return None
    path, version = match[2].strip("/"), None
    if "@" in path:
        path, version = path.rsplit("@", 1)
    qualifiers = {}
    for pair in (match[3] or "").split("&"):
        if "=" in pair:
            name, value = pair.split("=", 1)
            qualifiers[name.lower()] = unquote(value)
    parts = path.split("/")
    return dict(type=match[1].lower(), namespace="/".join(parts[:-1]), name=parts[-1], path=path,
                version=version, qualifiers=qualifiers)


def key_for(component):
    """Return (key, None) for an assessable package, (None, reason) for a gap, or (None, None)."""
    purl = component.get("purl") or ""
    p = parse(purl)
    if not p:
        if component.get("type") in NOT_PACKAGES and not purl:
            return None, None
        return None, "no package URL"
    if not p["version"] or not re.fullmatch(r"[^/@\s]+", p["version"]):
        return None, "no version"
    if p["type"] in LANGUAGE:
        return f"pkg:{p['type']}/{p['path']}@{p['version']}", None
    if p["type"] in OS_FAMILIES:
        return _os_key(p, component)
    return None, f"{p['type']} packages are not covered"


def _os_key(p, component):
    family = p["namespace"].lower()
    if family not in OS_FAMILIES[p["type"]]:
        return None, UNCOVERED.get(family, f"{p['type']} packages from {family or 'an unnamed distribution'} "
                                           "are not covered")
    family = FAMILY_NAMES.get(family, family)
    if p["type"] == "rpm":
        return _rpm_key(p, family)
    distro = p["qualifiers"].get("distro", "").lower()
    release = None
    if family == "alpine":
        match = re.fullmatch(r"(?:alpine-)?v?(\d+)\.(\d+)(?:\.\d+)*", distro)
        release = match and f"{match[1]}.{match[2]}"
    elif family == "debian":
        match = re.fullmatch(r"debian-(\d+)(?:\.\d+)*", distro)
        release = match and match[1]
    elif family == "ubuntu":
        match = re.fullmatch(r"ubuntu-(\d+\.\d+)", distro)
        release = match and match[1]
    if not release and family not in ROLLING:
        return None, "no distribution release in package URL"
    props = {x.get("name"): x.get("value") for x in component.get("properties") or [] if isinstance(x, dict)}
    name, version = unquote(p["name"]), unquote(p["version"])
    epoch = p["qualifiers"].get("epoch")
    if props.get(TRIVY + "SrcName"):
        name = props[TRIVY + "SrcName"]
        if props.get(TRIVY + "SrcVersion"):
            version = props[TRIVY + "SrcVersion"]
            if props.get(TRIVY + "SrcRelease"):
                version += "-" + props[TRIVY + "SrcRelease"]
            epoch = props.get(TRIVY + "SrcEpoch")
    elif p["qualifiers"].get("upstream"):  # Syft names the source package in an upstream qualifier
        name, _, upstream_version = p["qualifiers"]["upstream"].partition("@")
        version = upstream_version or version
    if epoch and epoch != "0" and ":" not in version:
        version = f"{epoch}:{version}"
    if not re.fullmatch(r"[^/@?#\s]+", name) or not re.fullmatch(r"[^/@?#\s]+", version):
        return None, "unreadable source package name or version"
    if family in ROLLING:
        only_subpackages = name != unquote(p["name"])
        return f"pkg:{p['type']}/{family}/{name}@{version}" + (f"?{SUBPACKAGES}" if only_subpackages else ""), None
    return f"pkg:{p['type']}/{family}/{name}@{version}?distro={family}-{release}", None


def _rpm_key(p, family):
    """Binary RPM name and epoch:version-release, because Rocky and Alma advisories list binary RPMs."""
    match = re.fullmatch(r"[a-z]+-(\d+)(?:\.\d+)*", p["qualifiers"].get("distro", "").lower())
    if not match:
        return None, "no distribution release in package URL"
    name, version = unquote(p["name"]), unquote(p["version"])
    epoch = p["qualifiers"].get("epoch")
    if epoch and epoch != "0" and ":" not in version:
        version = f"{epoch}:{version}"
    if not re.fullmatch(r"[^/@?#\s]+", name) or not re.fullmatch(r"[^/@?#\s]+", version):
        return None, "unreadable package name or version"
    return f"pkg:rpm/{family}/{name}@{version}?distro={family}-{match[1]}", None


def origin_key(key):
    """For a Wolfi subpackage key, the key its origin package would have."""
    return key.removesuffix("?" + SUBPACKAGES)


def applies(vuln, key):
    """False when Chainguard says the advisory affects the origin package but not its subpackages."""
    if origin_key(key) == key:
        return True
    hits = matching_affected(vuln.get("affected") or [], key)
    return not hits or any(((a.get("database_specific") or {}).get("chainguard") or {})
                           .get("applies_to_subpackages") is not False for a in hits)


def is_os(key):
    p = parse(key)
    return bool(p) and p["type"] in OS_FAMILIES


def ecosystem(key):
    p = parse(key)
    if p["namespace"] in ROLLING:
        return ROLLING[p["namespace"]]
    release = p["qualifiers"]["distro"].split("-", 1)[1]
    if p["namespace"] in RPM_ECOSYSTEMS:
        return f"{RPM_ECOSYSTEMS[p['namespace']]}:{release}"
    if p["namespace"] == "debian":
        return f"Debian:{release}"
    if p["namespace"] == "alpine":
        return f"Alpine:v{release}"
    year, month = release.split(".")
    return f"Ubuntu:{release}" + (":LTS" if month == "04" and int(year) % 2 == 0 else "")


def osv_query(key):
    if is_os(key):
        p = parse(key)
        return {"package": {"name": p["name"], "ecosystem": ecosystem(key)}, "version": p["version"]}
    return {"package": {"purl": key}}


def version(key):
    return unquote(parse(key)["version"])


def version_scheme(key):
    p = parse(key)
    return {"deb": "debian", "apk": "alpine", "rpm": "rpm"}.get(p["type"], p["type"]) if p else ""


def osv_name(key):
    """The package name as OSV writes it in affected[].package.name."""
    p = parse(key)
    namespace, name = unquote(p["namespace"]), unquote(p["name"])
    if p["type"] == "maven" and namespace:
        return f"{namespace}:{name}"
    if p["type"] in {"npm", "golang", "composer", "swift"} and namespace:
        return f"{namespace}/{name}"
    return name


def _same_name(a, b, kind):
    if kind == "pypi":
        return re.sub(r"[-_.]+", "-", a.lower()) == re.sub(r"[-_.]+", "-", b.lower())
    return a.lower() == b.lower()


def matching_affected(affected, key):
    """Affected entries for this package, so another package's ranges never set the fix."""
    p = parse(key)
    want = osv_name(key)
    eco = ecosystem(key) if is_os(key) else LANGUAGE[p["type"]]
    hits = [a for a in affected if isinstance(a, dict)
            and _same_name((a.get("package") or {}).get("name", ""), want, p["type"])
            and (a.get("package") or {}).get("ecosystem") == eco]
    return hits


def base(key):
    """Package identity without version or qualifiers, for acceptance scoping."""
    p = parse(key)
    if not p:
        return key.lower()
    return f"pkg:{p['type']}/{p['path']}".lower()


def label(key):
    p = parse(key)
    if not p:
        return key
    if p["type"] in OS_FAMILIES:
        text = f"{p['namespace']} {unquote(p['name'])} {unquote(p['version'] or '')}".strip()
        return text + (" (subpackages)" if origin_key(key) != key else "")
    return f"{p['type']} {osv_name(key)} {unquote(p['version'] or '')}".strip()
