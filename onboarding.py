"""Guided creation of a single-service inventory."""
import json
import os
from pathlib import Path
import shlex
from urllib.parse import urlsplit

from endpoint import endpoint_url


def initialize(path, read_bom):
    if path.exists():
        raise ValueError(f"{path} already exists. Choose another location with --out FILE.")
    print("Set up one service. Press Enter to keep a value in brackets.")
    try:
        url = ""
        while not url:
            try:
                url = endpoint_url(input("Service URL or hostname: ").strip())
            except ValueError as err:
                print(err)
        host = urlsplit(url).hostname
        name = input(f"Service name [{host}]: ").strip() or host
        owner = input("Owner or team [unspecified]: ").strip() or "unspecified"
        while True:
            exposure = input("Exposure (public/private/unknown) [unknown]: ").strip().lower() or "unknown"
            if exposure in {"public", "private", "unknown"}:
                break
            print("Choose public, private, or unknown.")
        service = dict(name=name, url=url, owner=owner, exposure=exposure)
        while True:
            filename = input("CycloneDX software inventory file (optional) [skip]: ").strip()
            if not filename:
                break
            bom = Path(filename).expanduser().resolve()
            try:
                read_bom(bom.read_bytes())
            except (ValueError, OSError, KeyError, TypeError, AttributeError) as err:
                print(f"Cannot read this software inventory: {err}")
                continue
            service["sbom"] = os.path.relpath(bom, path.parent.resolve())
            break
    except (EOFError, KeyboardInterrupt):
        raise ValueError("Setup cancelled. Run 'python3 ledger.py init' to start again.") from None
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump({"services": [service]}, output, indent=2)
        output.write("\n")
    print(f"Saved inventory to {path}.")
    command = ["python3", "ledger.py", "audit", "--inventory", str(path)]
    if "sbom" in service:
        print("The following audit sends package identifiers to the advisory providers.")
        command.append("--sync")
    command.extend(["--html", str(path.with_suffix(".report.html"))])
    print(shlex.join(command))
