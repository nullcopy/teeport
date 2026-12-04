{
  pkgs,
  enrollment,
  launcher,
  worker,
  configuration,
  appraisalPolicy,
  workerSocket ? "/run/teeport-workers/nvidia.sock",
}:
let
  inputs = pkgs.writeText "teeport-gpu-manifest-inputs.json" (
    builtins.toJSON {
      enrollment_sha256 = toString enrollment;
      launcher_sha256 = toString launcher;
      worker_sha256 = toString worker;
      configuration_sha256 = toString configuration;
      appraisal_policy_sha256 = toString appraisalPolicy;
      worker_socket = workerSocket;
    }
  );
in
pkgs.runCommand "teeport-gpu-worker-manifest.json" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  python3 - ${inputs} "$out" <<'PY'
  import hashlib, json, re, sys
  from pathlib import Path
  inputs = json.loads(Path(sys.argv[1]).read_text())
  socket = inputs.pop("worker_socket")
  if not re.fullmatch(r"/run/teeport-workers/[A-Za-z0-9_.-]+[.]sock", socket) or len(socket) >= 108:
      raise SystemExit("gpu_worker_socket_invalid")
  result = {"schema":"teeport.gpu-worker-manifest.v1", "worker_socket":socket}
  for key, name in inputs.items():
      path = Path(name)
      if not name.startswith("/nix/store/") or not path.is_file() or path.stat().st_size > 64*1024*1024:
          raise SystemExit("gpu_worker_artifact_invalid")
      result[key] = hashlib.sha256(path.read_bytes()).hexdigest()
  enrollment = json.loads(Path(inputs["enrollment_sha256"]).read_text())
  if (enrollment["schema"] != "teeport.nvidia.local-enrollment.v1"
      or enrollment["purpose"] != "production"
      or enrollment["launcher"] != inputs["launcher_sha256"]
      or enrollment["worker"] != inputs["worker_sha256"]
      or enrollment["config"] != inputs["configuration_sha256"]
      or enrollment["worker_socket"] != socket
      or enrollment["worker_sha256"] != result["worker_sha256"]
      or enrollment["config_sha256"] != result["configuration_sha256"]
      or enrollment["policy_sha256"] != result["appraisal_policy_sha256"]):
      raise SystemExit("gpu_worker_enrollment_mismatch")
  Path(sys.argv[2]).write_text(json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n")
  PY
''
