"""Generate CycloneDX SBOMs with Trivy or Syft for inventory entries that name a source.

An inventory entry with "source" (a directory, relative to the inventory) or "image" (a container
image reference) gets its SBOM written to .ledger/sbom/ next to the inventory, unless the entry
also names an "sbom" path. Generation runs locally; Trivy and Syft only contact registries to
pull images you name.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

TOOLS = ("trivy", "syft")
TIMEOUT = 900


def default_path(inventory_path, name):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.") or "service"
    digest = hashlib.sha256(name.encode()).hexdigest()[:8]
    return Path(inventory_path).parent / ".ledger" / "sbom" / f"{slug}-{digest}.cdx.json"


def location(inventory_path, service):
    """Where this entry's SBOM lives, or None when it has neither an SBOM nor a source."""
    if service.get("sbom"):
        return Path(inventory_path).parent / service["sbom"]
    if service.get("source") or service.get("image"):
        return default_path(inventory_path, service["name"])
    return None


def pick(tool="auto"):
    if tool != "auto":
        if not shutil.which(tool):
            raise ValueError(f"{tool} is not installed or not on PATH")
        return tool
    for candidate in TOOLS:
        if shutil.which(candidate):
            return candidate
    raise ValueError("install Trivy or Syft to generate SBOMs")


def command(tool, kind, target, out):
    if tool == "trivy":
        return ["trivy", "fs" if kind == "source" else "image", "--quiet", "--format", "cyclonedx",
                "--output", str(out), target]
    return ["syft", "scan", f"dir:{target}" if kind == "source" else target, "--quiet",
            "--output", f"cyclonedx-json={out}"]


def generate(kind, target, out, tool):
    if not isinstance(target, str) or not target or target.startswith("-"):
        raise ValueError(f"invalid {kind}: {target!r}")
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=out.parent, suffix=".tmp")
    os.close(handle)
    try:
        result = subprocess.run(command(tool, kind, target, temp), capture_output=True, text=True,
                                timeout=TIMEOUT)
        if result.returncode:
            detail = (result.stderr or result.stdout).strip().splitlines()
            raise ValueError(f"{tool} exited {result.returncode}: {detail[-1] if detail else 'no output'}")
        bom = json.loads(Path(temp).read_bytes())
        if bom.get("bomFormat") != "CycloneDX":
            raise ValueError(f"{tool} did not write a CycloneDX SBOM")
        os.replace(temp, out)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{tool} took longer than {TIMEOUT} s") from None
    finally:
        Path(temp).unlink(missing_ok=True)
    return out


def generate_all(inventory_path, data, tool="auto", *, preserve_bound=False):
    """Regenerate every SBOM that has a source. Returns {service: error} for failures."""
    wanted = [s for s in data["services"] if (s.get("source") or s.get("image"))
              and not (preserve_bound and "deployment" in s)]
    if not wanted:
        return {}
    chosen = pick(tool)
    errors = {}
    for service in wanted:
        if service.get("source") and service.get("image"):
            errors[service["name"]] = "choose either source or image, not both"
            continue
        kind = "source" if service.get("source") else "image"
        target = service[kind]
        if kind == "source":
            target = str((Path(inventory_path).parent / target).resolve())
        try:
            generate(kind, target, location(inventory_path, service), chosen)
        except (OSError, ValueError) as err:
            errors[service["name"]] = str(err)
    return errors
