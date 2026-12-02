{ corpus }:
let
  root = builtins.getFlake (toString ../../..);
  pkgs = import root.inputs.nixpkgs { system = "x86_64-linux"; };
  source = builtins.path { path = corpus; name = "public-nvidia-ocsp-captured"; };
in pkgs.runCommand "public-nvidia-ocsp-original-der" {
  nativeBuildInputs = [ pkgs.python3 ];
} ''
  mkdir -p "$out"
  cp ${source}/*.pem "$out/"
  export CORPUS=${source} OUTPUT="$out"
  python3 - <<'PY'
  import hashlib, json, os, pathlib
  source, out = pathlib.Path(os.environ["CORPUS"]), pathlib.Path(os.environ["OUTPUT"])
  ledger = json.loads((source / "ledger.json").read_text())
  assert ledger["state"] == "complete" and len(ledger["entries"]) == 6
  def sha(data):
      return hashlib.sha256(data).hexdigest()
  for entry in ledger["entries"]:
      assert entry["before"]["healthy"] and entry["after"]["healthy"]
      assert all(entry["inspection"].get(k) == v for k, v in
                 {"der": True, "nonce_check": 1, "ocsp_status": 0, "statuses": 1}.items())
      number = entry["number"]
      request = (source / entry["request"]).read_bytes()
      response = (source / f"response-{number}.der").read_bytes()
      assert sha(request) == entry["request_sha256"] and sha(response) == entry["response_sha256"]
      pair = {k: entry[k] for k in ("subject_sha256", "issuer_sha256", "nonce_sha256",
                                    "acquired_lower", "acquired_upper")}
      for kind, data in (("request", request), ("response", response)):
          name = f"{kind}-{number}.der"
          (out / name).write_bytes(data)
          pair[kind] = {"path": str(out / name), "sha256": sha(data)}
      manifest = {"schema": "teeport.nvidia.ocsp-cache.v1", "pairs": [pair]}
      (out / f"manifest-{number}.json").write_text(json.dumps(manifest, separators=(",", ":")))
  PY
''
