"""Build public runtime pins without enrolling newly discovered trust material."""

import hashlib
import json
from pathlib import Path
import re
import sys


def digest(path, maximum):
    path = Path(path)
    if not str(path).startswith("/nix/store/") or not path.is_file():
        raise ValueError("runtime_artifact_path_invalid")
    if path.stat().st_size > maximum:
        raise ValueError("runtime_artifact_limit")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin(path):
    return {"path": str(path), "sha256": digest(path, 64 * 1024 * 1024)}


def reviewed(record, maximum):
    if set(record) != {"path", "sha256"}:
        raise ValueError("runtime_reference_invalid")
    expected = record["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or expected == "0" * 64:
        raise ValueError("runtime_reference_digest_invalid")
    if digest(record["path"], maximum) != expected:
        raise ValueError("runtime_reference_digest_mismatch")
    return record


def build(source):
    result = {
        "schema_version": 1,
        "schema_launcher": pin(source["schema_launcher"]),
        "schema_worker": pin(source["schema_worker"]),
        "images": source["images"],
        "artifacts": source["artifacts"],
    }
    if len(result["images"]) > 16 or len(result["artifacts"]) > 256:
        raise ValueError("runtime_inventory_limit")
    total = 0
    for image in result["images"]:
        if set(image) != {"os_image_sha256", "files"} or len(image["files"]) > 64:
            raise ValueError("runtime_image_invalid")
        for file in image["files"]:
            if set(file) != {"name", "artifact"}:
                raise ValueError("runtime_image_file_invalid")
            record = reviewed(file["artifact"], 64 * 1024 * 1024)
            total += Path(record["path"]).stat().st_size
    if total > 100 * 1024 * 1024:
        raise ValueError("runtime_image_limit")
    total = 0
    kinds = {
        "approval", "trust-bundle", "verifier", "claim-mapping",
        "measurement-profile", "key-custody-profile", "serving-path-profile",
    }
    for artifact in result["artifacts"]:
        if set(artifact) != {"kind", "path", "sha256"} or artifact["kind"] not in kinds:
            raise ValueError("runtime_policy_artifact_invalid")
        reviewed({key: artifact[key] for key in ["path", "sha256"]}, 64 * 1024 * 1024)
        total += Path(artifact["path"]).stat().st_size
    if total > 256 * 1024 * 1024:
        raise ValueError("runtime_policy_artifact_limit")
    helper_fields = ("admission_launcher", "admission_worker", "admission_config")
    selected = [source.get(key) is not None for key in helper_fields]
    if any(selected) and not all(selected):
        raise ValueError("runtime_helper_incomplete")
    for key in (*helper_fields, "intel_collateral"):
        if source.get(key) is not None:
            result[key] = pin(source[key])
    helpers = source.get("gpu_helpers", [])
    if not isinstance(helpers, list) or len(helpers) > 16:
        raise ValueError("runtime_gpu_helper_limit")
    sockets, enrollments = set(), set()
    result["gpu_helpers"] = []
    for helper in helpers:
        fields = {"enrollment", "launcher", "worker", "configuration"}
        if set(helper) != fields | {"worker_socket"}:
            raise ValueError("runtime_gpu_helper_invalid")
        socket = helper["worker_socket"]
        if not re.fullmatch(r"/run/teeport-workers/[A-Za-z0-9_.-]+[.]sock", socket) or len(socket) >= 108:
            raise ValueError("runtime_gpu_socket_invalid")
        value = {key: pin(helper[key]) for key in fields}
        enrollment = value["enrollment"]["sha256"]
        if socket in sockets or enrollment in enrollments:
            raise ValueError("runtime_gpu_helper_duplicate")
        sockets.add(socket)
        enrollments.add(enrollment)
        value["worker_socket"] = socket
        result["gpu_helpers"].append(value)
    return result


if __name__ == "__main__":
    try:
        result = build(json.loads(Path(sys.argv[1]).read_text()))
        Path(sys.argv[2]).write_text(json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n")
    except (ValueError, OSError, TypeError, KeyError):
        # Public artifacts can contain untrusted excerpts; build errors stay fixed.
        raise SystemExit("runtime_inventory_invalid")
