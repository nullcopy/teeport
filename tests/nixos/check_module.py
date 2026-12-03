"""Check the generated public configuration and Rust/Nix limit parity."""

import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib


def main():
    config = tomllib.loads(Path(sys.argv[1]).read_text())
    defaults = json.loads(Path(sys.argv[2]).read_text())
    source = Path(sys.argv[3]).read_text()
    rust_defaults = {
        name: int(value.replace("_", ""))
        for name, value in re.findall(r"^\s+(\w+) = ([0-9_]+),", source, re.M)
    }
    rust_defaults["queue_requests"] = int(
        re.search(r"queue_requests: (\d+) \}", source)[1]
    )
    assert defaults == rust_defaults, "Rust/Nix limit defaults diverge"
    assert config["limits"] == defaults
    assert config["schema_version"] == 1
    assert config["clock_health"] == "linux-adjtimex"
    assert config["policy_sha256"] == hashlib.sha256(
        Path(config["policy_file"]).read_bytes()
    ).hexdigest()
    assert config["policy_file"].startswith("/nix/store/")
    assert config["policy_epoch_floor_file"] == "/var/lib/teeport-policy/floor.json"
    assert config["routes"] == []
    assert config["listen"] == ["127.0.0.1:8787"]
    assert not any("secret" in key or "credential" in key for key in config)
    print("Public config, exact-byte digest, and closed Rust/Nix defaults matched")


if __name__ == "__main__":
    main()
