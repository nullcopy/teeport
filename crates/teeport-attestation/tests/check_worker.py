"""Exercise the real one-shot worker with immutable, externally provisioned config."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile

LIMIT = 8 * 1024 * 1024
PROFILE = "teeport-offline-tdx-v1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def frame(data):
    return len(data).to_bytes(4, "big") + data


def limits():
    for kind, value in [
        (resource.RLIMIT_AS, 1024 * 1024 * 1024),
        (resource.RLIMIT_CPU, 10),
        (resource.RLIMIT_NOFILE, 64),
        (resource.RLIMIT_FSIZE, 16 * 1024 * 1024),
        (resource.RLIMIT_CORE, 0),
    ]:
        resource.setrlimit(kind, (value, value))


def no_duplicates(pairs):
    value = {}
    for key, entry in pairs:
        if key in value:
            raise ValueError("duplicate_reply")
        value[key] = entry
    return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--negative-config", type=Path, action="append", default=[])
    args = parser.parse_args()
    fixtures = Path(__file__).resolve().parent.parent / "fixtures"
    fixture = json.loads((fixtures / "quote-report.json").read_bytes())
    quote = (fixtures / "dstack_legacy_quote_exact").read_bytes()
    launch_bytes = args.config.read_bytes()
    launch = json.loads(launch_bytes)
    config_bytes = Path(launch["config"]["path"]).read_bytes()
    config = json.loads(config_bytes)
    assert sha(config_bytes) == launch["config"]["sha256"]
    assert sha(args.worker.read_bytes()) == config["worker_sha256"]
    assert config["images"] == [], "this corpus requires an empty image inventory"
    request = {
        "version": 1,
        "profile": PROFILE,
        "operation": "cpu-runtime",
        "request_id": "11" * 32,
        "context_sha256": "22" * 32,
        "quote_hex": quote.hex(),
        "event_log": fixture["event_log"],
        "vm_config": fixture["vm_config"],
        "time": {
            "basis": "caller-healthy-utc-v1",
            "utc_lower": 1771500000,
            "utc_upper": 1771500000,
        },
    }
    positive = 0
    negative = 0
    parent = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else "/tmp"
    with tempfile.TemporaryDirectory(prefix="teeport-worker-check-", dir=parent) as scratch:
        def invoke(data, config_path=args.config, extra_args=(), with_config=True):
            env = {"LANG": "C.UTF-8", "TZ": "UTC"}
            if with_config:
                env["TEEPORT_HELPER_CONFIG"] = str(config_path)
            return subprocess.run(
                [str(args.worker), *extra_args],
                input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=scratch, timeout=30, preexec_fn=limits, check=False,
            )

        def deny(name, data, **kwargs):
            nonlocal negative
            result = invoke(data, **kwargs)
            assert result.returncode != 0, name
            assert result.stdout == b"" and result.stderr == b"", name
            negative += 1

        def accept(value, data):
            nonlocal positive
            result = invoke(frame(data))
            assert result.returncode == 0 and result.stderr == b"", "positive_exit"
            assert 4 < len(result.stdout) <= 1024 * 1024 + 4, "positive_bound"
            size = int.from_bytes(result.stdout[:4], "big")
            assert size == len(result.stdout) - 4, "positive_exact_frame"
            reply = json.loads(result.stdout[4:], object_pairs_hook=no_duplicates)
            expected = {
                "version": 1, "profile": PROFILE, "purpose": "diagnostic-only",
                "operation": "cpu-runtime", "request_id": value["request_id"],
                "context_sha256": value["context_sha256"], "request_sha256": sha(data),
                "launcher_config_sha256": sha(launch_bytes),
                "configuration_sha256": sha(config_bytes),
                "worker_sha256": config["worker_sha256"],
                "collateral_sha256": config["collateral"]["sha256"],
                "quote_sha256": sha(quote),
                "event_log_sha256": sha(value["event_log"].encode()),
                "vm_config_sha256": sha(value["vm_config"].encode()),
                "time_basis": "caller-healthy-utc-v1",
                "utc_lower": value["time"]["utc_lower"],
                "utc_upper": value["time"]["utc_upper"],
            }
            for key, entry in expected.items():
                assert reply[key] == entry, "positive_context_" + key
            assert set(reply) == set(expected) | {"not_appraised", "finding"}, "positive_closed_reply"
            assert "admission" in reply["not_appraised"] and "clock-health" in reply["not_appraised"]
            finding = reply["finding"]
            assert set(finding) == {"scope", "cpu", "runtime", "os_image"}
            assert finding["scope"] == "cpu-runtime" and finding["os_image"] == "not-verified"
            assert finding["cpu"]["report_data"] == fixture["report_data"]
            for status in ["tcb_status", "platform_tcb_status", "qe_tcb_status"]:
                assert finding["cpu"][status] == "UpToDate"
            assert len(finding["runtime"]["compose_sha256"]) == 64
            assert not any(key in reply for key in ["is_valid", "admitted", "verified"])
            positive += 1

        payload = encode(request)
        accept(request, payload)
        changed = copy.deepcopy(request)
        changed["request_id"] = "33" * 32
        changed["context_sha256"] = "44" * 32
        changed["vm_config"] = json.dumps(json.loads(changed["vm_config"]), indent=2)
        accept(changed, json.dumps(changed, indent=2).encode())

        for name, mutate in [
            ("full-boot-cache-miss", lambda v: v.update(operation="full-boot")),
            ("invalid-signature", lambda v: v.update(quote_hex=(quote[:600] + bytes([quote[600] ^ 1]) + quote[601:]).hex())),
            ("trailing-quote", lambda v: v.update(quote_hex=fixture["quote"])),
            ("empty-quote", lambda v: v.update(quote_hex="")),
            ("missing-runtime", lambda v: v.update(event_log="[]")),
            ("unknown-field", lambda v: v.update(verified=True)),
            ("request-selected-artifacts", lambda v: v.update(images=[])),
            ("missing-context", lambda v: v.pop("context_sha256")),
            ("version-confusion", lambda v: v.update(version=2)),
            ("profile-confusion", lambda v: v.update(profile="other")),
            ("operation-confusion", lambda v: v.update(operation="admit")),
            ("literal-type", lambda v: v.update(version="1")),
            ("uppercase-quote", lambda v: v.update(quote_hex=v["quote_hex"].upper())),
            ("oversized-quote-field", lambda v: v.update(quote_hex="00" * (64 * 1024 + 1))),
            ("uncertain-time", lambda v: v["time"].update(utc_upper=v["time"]["utc_lower"] + 61)),
            ("reversed-time", lambda v: v["time"].update(utc_upper=v["time"]["utc_lower"] - 1)),
            ("untrusted-time-basis", lambda v: v["time"].update(basis="provider")),
            ("unknown-time-field", lambda v: v["time"].update(healthy=True)),
            ("expired-collateral", lambda v: v["time"].update(utc_lower=1900000000, utc_upper=1900000000)),
            ("unsupported-vm-field", lambda v: v.update(vm_config=v["vm_config"][:-1] + ',"unknown":true}')),
        ]:
            changed = copy.deepcopy(request)
            mutate(changed)
            deny(name, frame(encode(changed)))

        events = json.loads(request["event_log"])
        for name, changed_events in [
            ("omitted-post-ready-event", events[:-1]),
            ("missing-ready-boundary", [v for v in events if v["event"] != "system-ready"]),
        ]:
            changed = copy.deepcopy(request)
            changed["event_log"] = json.dumps(changed_events)
            deny(name, frame(encode(changed)))

        for name, data in [
            ("duplicate-envelope-field", frame(payload[:-1] + b',"version":1}')),
            ("trailing-json", frame(payload + b"{}")),
            ("invalid-utf8", frame(b"\xff")),
            ("empty-frame", b"\0" * 4),
            ("oversized-frame", (LIMIT + 1).to_bytes(4, "big")),
            ("truncated-header", b"\0\0"),
            ("truncated-payload", frame(payload)[:-1]),
            ("trailing-frame-byte", frame(payload) + b"\0"),
            ("multiple-frames", frame(payload) * 2),
        ]:
            deny(name, data)
        deny("extra-argument", frame(payload), extra_args=("--untrusted",))
        deny("missing-config", frame(payload), with_config=False)
        writable = Path(scratch) / "untrusted-config.json"
        writable.write_bytes(launch_bytes)
        deny("non-store-config", frame(payload), config_path=writable)
        for path in args.negative_config:
            deny("invalid-immutable-config", frame(payload), config_path=path)

    print(f"worker protocol: {positive} positive, {negative} negative cases passed")


if __name__ == "__main__":
    main()
