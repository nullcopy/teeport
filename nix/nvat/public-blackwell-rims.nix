# Exact public collateral, not route enrollment or a CC/DevTools mapping.
{ pkgs }:
let
  inputs = [
    {
      id = "NV_GPU_CC_DRIVER_GB110_595.91.07";
      responseSha256 = "1c8cccb959899471b2e1f3bbdd6f1a35660c36c3ac4ba51981b7dec404ed3e11";
      xmlSha256 = "265e3bd2775d44c8799158c14a7bfb7882e2687464cf45c66bc3dda0c2beb40c";
    }
    {
      id = "NV_GPU_VBIOS_G540_0216_887_971064000C";
      responseSha256 = "2be7ab479065bf0e1fe4f2f3fb3fd0eab6d10f3fd550965d09054e20e3b4170d";
      xmlSha256 = "8381ddcdc4f8610d4066e6144081a51157ad74bbecd6ee611f322ca4d314a1e6";
    }
  ];
  provision = input:
    let
      response = pkgs.fetchurl {
        name = "nvidia-rim-${input.id}.json";
        url = "https://rim.attestation.nvidia.com/v1/rim/${input.id}";
        sha256 = input.responseSha256;
        curlOptsList = [
          "--max-filesize" "8388608" "--max-time" "20" "--max-redirs" "0"
          "--proxy" "" "--noproxy" "*"
        ];
      };
      xml = pkgs.runCommand "nvidia-rim-${input.id}.xml" {
        nativeBuildInputs = [ pkgs.python3 ];
      } ''
        python3 - ${response} "$out" <<'PY'
        import base64, hashlib, json, pathlib, sys
        raw = pathlib.Path(sys.argv[1]).read_bytes()
        assert 0 < len(raw) <= 8 * 1024 * 1024
        assert hashlib.sha256(raw).hexdigest() == "${input.responseSha256}"
        def unique(pairs):
            result = {}
            for key, value in pairs:
                assert key not in result
                result[key] = value
            return result
        response = json.loads(raw, object_pairs_hook=unique)
        assert response["id"] == "${input.id}" and response["rim_format"] == "TCG"
        xml = base64.b64decode(response["rim"], validate=True)
        assert 0 < len(xml) <= 8 * 1024 * 1024 and b"\0" not in xml
        assert hashlib.sha256(xml).hexdigest() == "${input.xmlSha256}"
        assert response["sha256"] == "${input.xmlSha256}"
        pathlib.Path(sys.argv[2]).write_bytes(xml)
        PY
      '';
    in {
      inherit (input) id;
      artifact = { path = xml; sha256 = input.xmlSha256; };
    };
in map provision inputs
