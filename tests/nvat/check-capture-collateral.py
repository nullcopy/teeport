#!/usr/bin/env python3
"""Real retained NVIDIA DER negatives through the production-root cache adapter."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--clock", type=Path, required=True)
    args = parser.parse_args()
    directory = args.directory.resolve()
    baseline = json.loads((directory / "verification.json").read_text())
    target = next(row["index"] for row in baseline["results"] if row["authenticated"])
    prepared = json.loads((directory / "prepared.json").read_text())
    pair = next(p for p in prepared["pairs"] if p["index"] == target)
    original = json.loads((directory / "cache-with-crls.json").read_text())
    record = next(p for p in original["pairs"] if p["subject_sha256"] == pair["subject_sha256"]
                  and p["issuer_sha256"] == pair["issuer_sha256"])
    output = Path(tempfile.mkdtemp(prefix="signed-der-negative-", dir=directory))
    for suffix in ("subject.pem", "issuer.pem", "path.pem"):
        shutil.copyfile(directory / f"{target}-{suffix}", output / f"{target}-{suffix}")
    prepared["pairs"] = [pair]
    (output / "prepared.json").write_text(json.dumps(prepared))
    previous = baseline["clock"]["sample"]

    def freeze(path):
        value = subprocess.check_output(["nix-store", "--add-fixed", "sha256", str(path)],
                                        stderr=subprocess.DEVNULL).decode().strip()
        return {"path": value, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    for mode, field, expected in [
        ("mutate-response-signature", "response", 9),
        ("mutate-request-nonce", "request", 6),
    ]:
        changed = output / f"{mode}.der"
        subprocess.run([str(args.tool), mode, record[field]["path"], str(changed), "negative-test"],
                       check=True, stdout=subprocess.DEVNULL, timeout=3)
        row = copy.deepcopy(record)
        row[field] = freeze(changed)
        if field == "request":
            row["nonce_sha256"] = hashlib.sha256(b"X" * 32).hexdigest()
        manifest = {"schema": original["schema"], "pairs": [row],
                    "responder_crls": original["responder_crls"]}
        manifest_path = output / f"{mode}.json"
        manifest_path.write_text(json.dumps(manifest))
        immutable = freeze(manifest_path)["path"]
        clock = subprocess.check_output([str(args.clock), previous])
        value = json.loads(clock)
        assert value["healthy"]
        previous = value["sample"]
        (output / "clock.json").write_bytes(clock)
        subprocess.run([str(args.tool), "verify", str(output), immutable, str(output / "clock.json")],
                       check=True, stdout=subprocess.DEVNULL, timeout=5)
        result = json.loads((output / "verification.json").read_text())["results"][0]
        assert not result["authenticated"] and result["failure"] == expected
    print("actual_nvidia_ocsp_signature_mutation=denied actual_request_nonce_mutation=denied admission=false")


if __name__ == "__main__":
    main()
