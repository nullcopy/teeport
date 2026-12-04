{
  pkgs,
  package,
  src,
}:
pkgs.runCommand "teeport-package-contract" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  python3 - ${package} ${src} "$out" <<'PY'
  import hashlib, json, os, subprocess, sys
  from pathlib import Path
  package, source, output = map(Path, sys.argv[1:])
  binary = package / "bin/teeport"
  assert os.access(binary, os.X_OK)
  for name in ["teeport-schema-worker", "teeport-helper-launcher", "teeport-attestation-worker",
               "teeport-admission-worker"]:
      assert os.access(package / "bin" / name, os.X_OK), name
  assert subprocess.check_output([binary, "--version"], text=True) == "teeport 0.1.0\n"
  help_text = subprocess.check_output([binary, "--help"], text=True)
  for command in ["serve", "check-config", "diagnose", "advance-policy-floor"]:
      assert f"teeport {command} --config PATH" in help_text
  code = binary.read_bytes()
  for marker in [b"TEEPORT_TEST_SCENARIO", b"synthetic_test_only", b"socket_fixture::sdk_server"]:
      assert marker not in code, "test-only fixture entry point in production binary"
  assert not (package / "bin/teeport-socket-fixture-tests").exists()
  assert (package / "share/licenses/teeport/LICENSE").read_bytes() == (source / "LICENSE").read_bytes()
  assert (package / "share/teeport/examples/opencode.json").read_bytes() == (source / "tests/opencode/stock/opencode.json").read_bytes()
  for name in ["operations", "local-api", "attestation-policy", "venice-legacy"]:
      assert (package / f"share/teeport/contracts/{name}.md").read_bytes() == (source / f"docs/design/{name}.md").read_bytes()
  notices = package / "share/licenses/teeport/upstream"
  receipt = json.loads((notices / "receipt.json").read_text())
  assert receipt["legal_clearance"] is False
  assert receipt["checked_inventory_lock"] == hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest()
  output.write_text("Production CLI, stock example, contracts, and exact-lock notice receipt match; legal_clearance=false.\n")
  PY
''
