"""Check exact GPU package pins and closed runtime inventory boundaries."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location("inventory", sys.argv[1])
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)
manifest, runtime, paths = [json.loads(Path(p).read_text()) for p in sys.argv[2:5]]
fields = {
    "enrollment": "enrollment_sha256",
    "launcher": "launcher_sha256",
    "worker": "worker_sha256",
    "configuration": "configuration_sha256",
    "appraisalPolicy": "appraisal_policy_sha256",
}
assert set(manifest) == {"schema", "worker_socket", *fields.values()}
assert manifest["schema"] == "teeport.gpu-worker-manifest.v1"
assert manifest["worker_socket"] == paths["workerSocket"]
helper = runtime["gpu_helpers"][0]
for name, field in fields.items():
    expected = hashlib.sha256(Path(paths[name]).read_bytes()).hexdigest()
    assert manifest[field] == expected
    if name != "appraisalPolicy":
        assert helper[name] == {"path": paths[name], "sha256": expected}

source = {
    "schema_launcher": paths["launcher"],
    "schema_worker": paths["worker"],
    "images": [],
    "artifacts": [],
    "gpu_helpers": [{
        key: paths[key] for key in ("enrollment", "launcher", "worker", "configuration")
    } | {"worker_socket": paths["workerSocket"]}],
}
assert inventory.build(source) == runtime
for mutate in (
    lambda x: x["gpu_helpers"].append(copy.deepcopy(x["gpu_helpers"][0])),
    lambda x: x["gpu_helpers"].append(
        x["gpu_helpers"][0] | {"worker_socket": "/run/teeport-workers/other.sock"}
    ),
    lambda x: x["gpu_helpers"].append(
        x["gpu_helpers"][0] | {"enrollment": paths["configuration"]}
    ),
    lambda x: x["gpu_helpers"].__imul__(17),
    lambda x: x["gpu_helpers"][0].update(worker_socket="/tmp/nvidia.sock"),
    lambda x: x["gpu_helpers"][0].update(worker_socket="/run/teeport-workers/../nvidia.sock"),
    lambda x: x["gpu_helpers"][0].update(approval_waiver=True),
    lambda x: x["gpu_helpers"][0].pop("enrollment"),
    lambda x: x["gpu_helpers"][0].update(worker="/missing"),
):
    changed = copy.deepcopy(source)
    mutate(changed)
    try:
        inventory.build(changed)
    except (ValueError, KeyError):
        pass
    else:
        raise AssertionError("invalid GPU inventory accepted")
print("Five GPU manifest pins and runtime helper boundaries verified.")
