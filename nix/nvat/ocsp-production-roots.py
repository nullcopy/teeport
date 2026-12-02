"""Extract only the three production anchors from the pinned, unmodified SDK."""
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
roots = dict(re.findall(r'const std::string (\w+) = R"\((.*?)\)";', source, re.S))
selected = ("DEVICE_ROOT_CERT", "RIM_ROOT_CERT", "RIM_ROOT_CERT_CA001")
assert set(roots) == set(selected) | {"RIM_ROOT_CERT_CA001_DEV"}
if len(sys.argv) == 3:
    header = "#pragma once\nnamespace teeport_nvidia { namespace ocsp { namespace production_roots {\n"
    for name in selected:
        header += f'const char {name}[] = R"({roots[name]})";\n'
    header += "}}}\n"
    pathlib.Path(sys.argv[2]).write_text(header)
else:
    assert len(sys.argv) == 4 and sys.argv[2] == "--check-object"
    obj = pathlib.Path(sys.argv[3]).read_bytes()
    for name, pem in roots.items():
        assert (pem.encode() in obj) == (name in selected), name
