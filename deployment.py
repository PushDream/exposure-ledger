"""Correlate trusted build output with an observed deployment of one workload."""
import datetime as dt
import json
import re
import subprocess


def required(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"deployment evidence needs {key}")
    return value


def verify(folder, service, sbom_hash, now):
    if "deployment" not in service:
        return {"state": "untracked"}
    spec = service["deployment"]
    if not isinstance(spec, dict):
        raise ValueError("deployment must specify environment, build and runtime")
    env = required(spec, "environment")
    paths = [folder / required(spec, key) for key in ("build", "runtime")]
    result = dict(environment=env, state="unverified")
    try:
        build, runtime = [json.loads(path.read_bytes()) for path in paths]
        if not isinstance(build, dict) or not isinstance(runtime, dict):
            raise ValueError("build and runtime records must be JSON objects")
        built, running = required(build, "release_id"), required(runtime, "release_id")
        result.update(build_release=built, running_release=running)
        if required(runtime, "service") != service["name"] or required(runtime, "environment") != env:
            raise ValueError("runtime record belongs to another service or environment")
        digest = required(build, "sbom_sha256")
        if not re.fullmatch("[0-9a-fA-F]{64}", digest) or digest.lower() != sbom_hash:
            raise ValueError("build record does not match the supplied SBOM SHA-256")
        stamp = dt.datetime.fromisoformat(required(runtime, "observed_at").replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("runtime observation needs a timezone")
        result["observed_at"] = stamp.astimezone(dt.timezone.utc).isoformat()
        if not -dt.timedelta(minutes=5) <= now - stamp <= dt.timedelta(days=1):
            raise ValueError("runtime observation is stale or in the future")
        if built != running:
            raise ValueError("the observed workload runs a different release")
        result["state"] = "matched"
    except (OSError, ValueError) as error:
        result["reason"] = str(error)
    return result


def capture(service, environment, container):
    if not container or container.startswith("-"):
        raise ValueError("invalid container name")
    try:
        proc = subprocess.run(["docker", "container", "inspect", "--format", "{{.State.Running}} {{.Image}}",
                               container], text=True, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired as err:
        raise ValueError("Docker did not return a runtime observation within 30 seconds") from err
    if proc.returncode:
        raise ValueError(f"docker inspect failed: {proc.stderr.strip()}")
    match = re.fullmatch(r"true (sha256:[a-f0-9]{64})", proc.stdout.strip())
    if not match:
        raise ValueError("expected a running container with an immutable image ID")
    return dict(service=service, environment=environment, container=container, release_id=match[1],
                observed_at=dt.datetime.now(dt.timezone.utc).isoformat())
