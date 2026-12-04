{
  pkgs,
  worker,
  images,
}:
let
  inputs = pkgs.writeText "teeport-admission-config-inputs.json" (
    builtins.toJSON {
      worker = toString worker;
      inherit images;
    }
  );
in
pkgs.runCommand "teeport-admission-worker.json" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  python3 - ${inputs} "$out" <<'PY'
  import hashlib, json, sys
  from pathlib import Path
  source = json.loads(Path(sys.argv[1]).read_text())
  worker = Path(source["worker"])
  if not str(worker).startswith("/nix/store/") or not worker.is_file() or worker.stat().st_size > 64*1024*1024:
      raise SystemExit("admission_worker_invalid")
  if not isinstance(source["images"], list) or not 1 <= len(source["images"]) <= 16:
      raise SystemExit("admission_images_invalid")
  result = {"schema":"teeport.admission-worker.v1",
            "worker_sha256":hashlib.sha256(worker.read_bytes()).hexdigest(),
            "images":source["images"]}
  Path(sys.argv[2]).write_text(json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n")
  PY
''
