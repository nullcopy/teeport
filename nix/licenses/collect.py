#!/usr/bin/env python3
"""Materialize pinned upstream notices offline; never grant legal clearance."""

import argparse
import hashlib
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib

MAX_ARCHIVE = 256 * 1024 * 1024
MAX_NOTICE = 16 * 1024 * 1024
MAX_BUNDLE = 256 * 1024 * 1024
MAX_MANIFEST = 8 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")
REVISION = re.compile(r"[0-9a-f]{40}\Z")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]*\Z")
SCOPES = {"root-linux-all-features", "native-regorus-linux"}


class NoticeError(Exception):
    """Fixed errors contain no cache paths or source contents."""


def require(condition, code):
    if not condition:
        raise NoticeError(code)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_manifest_member")
        result[key] = value
    return result


def read_json(path):
    data = pathlib.Path(path).read_bytes()
    require(len(data) <= MAX_MANIFEST, "manifest_size")
    return json.loads(data, object_pairs_hook=unique_object)


def relative(value):
    require(isinstance(value, str) and bool(value), "relative_path")
    require(
        not value.startswith("/")
        and "\\" not in value
        and "\0" not in value
        and all(p not in ("", ".", "..") for p in value.split("/")),
        "relative_path",
    )
    return value


def repository(value):
    require(isinstance(value, str), "repository")
    value = value.removesuffix(".git").rstrip("/")
    require(re.fullmatch(r"https://github.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value),
            "repository")
    return value


def indexed(items):
    result = {}
    for item in items:
        key = item["id"]
        require(isinstance(key, str) and ID.fullmatch(key), "identifier")
        require(key not in result, "duplicate_identifier")
        result[key] = item
    return result


def validate_manifest(manifest):
    require(set(manifest) ==
            {"schema", "scope", "open_items", "sources", "packages", "supplements"},
            "manifest_fields")
    require(manifest["schema"] == 1, "schema")
    require(manifest["scope"]["legal_clearance"] is False, "not_legal_clearance")
    require(manifest["scope"]["target"] == "x86_64-unknown-linux-gnu", "target")
    require(HEX.fullmatch(manifest["scope"]["root_resolution_sha256"]), "resolution_digest")
    require(HEX.fullmatch(manifest["scope"]["native_lock_sha256"]), "resolution_digest")
    require(isinstance(manifest["open_items"], list) and bool(manifest["open_items"]),
            "review_scope")
    sources = indexed(manifest["sources"])
    packages = indexed(manifest["packages"])
    supplements = indexed(manifest["supplements"])
    for source in sources.values():
        kind = source["kind"]
        if kind in ("crate-archive", "native-archive"):
            relative(source["filename"])
            require("/" not in source["filename"], "archive_filename")
            relative(source["archive_prefix"])
            require("/" not in source["archive_prefix"], "archive_prefix")
            require(HEX.fullmatch(source["sha256"]), "archive_digest")
            require(source["url"].startswith("https://"), "source_url")
            if kind == "crate-archive":
                name, version = source["name"], source["version"]
                require(source["id"] == f"crate-{name}-{version}", "crate_identity")
                require(source["filename"] == f"{name}-{version}.crate", "crate_identity")
                require(source["archive_prefix"] == f"{name}-{version}", "crate_identity")
                require(source["url"] ==
                        f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
                        "crate_url")
            if "vcs" in source:
                require(REVISION.fullmatch(source["vcs"]["commit"]), "vcs_revision")
                require(HEX.fullmatch(source["vcs"]["vcs_info_sha256"]), "vcs_digest")
            seen = set()
            for notice in source["notices"] + source.get("evidence_files", []):
                path = relative(notice["path"])
                require(path not in seen, "duplicate_notice")
                seen.add(path)
                require(HEX.fullmatch(notice["sha256"]), "notice_digest")
                require(type(notice["bytes"]) is int and 0 < notice["bytes"] <= MAX_NOTICE,
                        "notice_size")
                require(notice.get("kind", "packaged-notice") in
                        ("packaged-notice", "package-declaration", "source-license-header"),
                        "notice_kind")
        elif kind == "git-files":
            repo = repository(source["repository"])
            revision = source["revision"]
            require(REVISION.fullmatch(revision), "git_revision")
            seen = set()
            for item in source["files"]:
                path = relative(item["path"])
                require(path not in seen, "duplicate_notice")
                seen.add(path)
                require(HEX.fullmatch(item["sha256"]), "notice_digest")
                require(type(item["bytes"]) is int and 0 < item["bytes"] <= MAX_NOTICE,
                        "notice_size")
                require(item["kind"] in
                        ("license-text", "license-declaration", "source-license-header"),
                        "notice_kind")
                require(item["url"] ==
                        repo.replace("https://github.com/", "https://raw.githubusercontent.com/")
                        + f"/{revision}/{path}", "immutable_git_url")
        else:
            raise NoticeError("source_kind")
    for package in packages.values():
        require(package["id"] == package["name"] + "@" + package["version"], "package_identity")
        require(package["source"] in sources, "package_source")
        require(bool(package["scopes"]) and set(package["scopes"]) <= SCOPES, "package_scope")
        source = sources[package["source"]]
        if source["kind"] == "crate-archive":
            require(source["name"] == package["name"] and source["version"] == package["version"],
                    "package_source")
            require(bool(source["notices"]) or bool(package["supplements"]),
                    "missing_notice_provenance")
        for key in package["supplements"]:
            require(key in supplements and package["id"] in supplements[key]["packages"],
                    "supplement_coverage")
    for supplement in supplements.values():
        path = relative(supplement["path"])
        relative(supplement["file"])
        require(supplement["file"].startswith("notices/"), "supplement_file")
        repo = repository(supplement["repository"])
        revision = supplement["commit"]
        require(REVISION.fullmatch(revision), "supplement_revision")
        require(HEX.fullmatch(supplement["sha256"]), "supplement_digest")
        require(type(supplement["bytes"]) is int and 0 < supplement["bytes"] <= MAX_NOTICE,
                "supplement_size")
        require(supplement["kind"] in ("license-text", "license-declaration"), "supplement_kind")
        require(supplement["url"] ==
                repo.replace("https://github.com/", "https://raw.githubusercontent.com/")
                + f"/{revision}/{path}", "immutable_supplement_url")
        require(bool(supplement["packages"]), "supplement_coverage")
        for key in supplement["packages"]:
            require(key in packages and supplement["id"] in packages[key]["supplements"],
                    "supplement_coverage")
            source = sources[packages[key]["source"]]
            vcs = source.get("vcs", {})
            require(repository(vcs.get("repository")) == repo
                    and vcs.get("commit") == revision, "supplement_vcs_provenance")
    return sources, packages


def verified_file(path, expected, maximum):
    """Return only the bounded bytes hashed from one stable regular-file fd."""
    path = pathlib.Path(path)
    require(".." not in path.parts, "input_path")
    parts = path.parts[1:] if path.is_absolute() else path.parts
    require(bool(parts), "input_path")
    directory = os.open("/" if path.is_absolute() else ".",
                        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in parts[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                            | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                     | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, "rb") as file:
            before = os.fstat(file.fileno())
            require(stat.S_ISREG(before.st_mode), "input_kind")
            require(before.st_size <= maximum, "input_size")
            data = file.read(maximum + 1)
            require(len(data) <= maximum, "input_size")
            after = os.fstat(file.fileno())
            current = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
            identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size,
                                  s.st_mtime_ns, s.st_ctime_ns)
            require(identity(before) == identity(after) == identity(current)
                    and len(data) == before.st_size, "input_mutation")
        require(sha256(data) == expected, "input_digest")
        return data
    finally:
        os.close(directory)


def leading_notice(data, name, complete=True):
    """Keep an exact leading comment prefix, not a rewritten copyright notice."""
    suffix = pathlib.PurePosixPath(name).suffix.lower()
    if suffix not in (".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".s", ".pl", ".pm",
                      ".py", ".sh", ".go", ".inc"):
        return b""
    lines = []
    block = False
    stopped = False
    for line in data.splitlines(keepends=True):
        stripped = line.lstrip()
        if block:
            lines.append(line)
            if b"*/" in line:
                block = False
            continue
        if not stripped.strip():
            lines.append(line)
        elif stripped.startswith(b"/*"):
            lines.append(line)
            block = b"*/" not in stripped[2:]
        elif stripped.startswith((b"//", b";")):
            lines.append(line)
        elif stripped.startswith(b"#") and not re.match(
                rb"#\s*(include|define|if|ifdef|ifndef|else|elif|endif|pragma|error)\b", stripped):
            lines.append(line)
        else:
            stopped = True
            break
    # Never emit a truncated block comment or a partial input line.
    if block or (not complete and not stopped):
        return b""
    result = b"".join(lines)
    if not re.search(rb"copyright|SPDX-License-Identifier|permission to use|redistribution and use",
                     result, re.I):
        return b""
    return result


class Bundle:
    def __init__(self, directory):
        self.directory = directory
        self.total = 0
        self.receipts = []
        self.paths = set()

    def add(self, destination, data, source, path, input_sha256, kind):
        relative(destination)
        require(destination not in self.paths, "output_collision")
        require(0 < len(data) <= MAX_NOTICE, "notice_size")
        self.total += len(data)
        require(self.total <= MAX_BUNDLE, "bundle_size")
        self.paths.add(destination)
        target = self.directory / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        self.receipts.append({
            "file": destination, "bytes": len(data), "sha256": sha256(data),
            "source": source, "source_path": path, "source_file_sha256": input_sha256,
            "kind": kind,
        })


def collect_archive(source, archive_path, bundle):
    snapshot = verified_file(archive_path, source["sha256"], MAX_ARCHIVE)
    expected = {n["path"]: n for n in source["notices"]}
    expected.update({n["path"]: n for n in source.get("evidence_files", [])})
    found = set()
    seen = set()
    vcs_bytes = None
    package_bytes = None
    with tarfile.open(fileobj=io.BytesIO(snapshot)) as archive:
        for member in archive:
            if member.isdir():
                continue
            require(member.isfile(), "archive_entry_kind")
            prefix, separator, path = member.name.partition("/")
            require(separator and prefix == source["archive_prefix"], "archive_prefix")
            relative(path)
            require(path not in seen, "duplicate_archive_member")
            seen.add(path)
            file = archive.extractfile(member)
            require(file is not None, "archive_member")
            if path in expected:
                item = expected[path]
                require(member.size == item["bytes"], "notice_size")
                data = file.read(MAX_NOTICE + 1)
                require(sha256(data) == item["sha256"], "notice_digest")
                kind = item.get("kind", "packaged-notice")
                destination = f"sources/{source['id']}/{path}"
                if kind == "source-license-header":
                    data = leading_notice(data, path)
                    require(bool(data), "source_notice_header")
                    destination = f"headers/{source['id']}/{path}.txt"
                bundle.add(destination, data, source["id"], path, item["sha256"], kind)
                found.add(path)
            elif path in (".cargo_vcs_info.json", "Cargo.toml"):
                data = file.read(MAX_NOTICE + 1)
                require(len(data) <= MAX_NOTICE, "declaration_size")
                if path == ".cargo_vcs_info.json":
                    vcs_bytes = data
                else:
                    package_bytes = data
            else:
                initial = file.read(65536)
                header = leading_notice(initial, path, complete=member.size <= len(initial))
                if header:
                    digest = hashlib.sha256(initial)
                    while chunk := file.read(65536):
                        digest.update(chunk)
                    bundle.add(f"headers/{source['id']}/{path}.txt", header, source["id"],
                               path, digest.hexdigest(), "leading-source-notice")
    require(found == set(expected), "missing_packaged_notice")
    if source["kind"] == "crate-archive" and "vcs" in source:
        require(vcs_bytes is not None and package_bytes is not None, "missing_vcs_evidence")
        expected_vcs = source["vcs"]
        require(sha256(vcs_bytes) == expected_vcs["vcs_info_sha256"], "vcs_digest")
        actual = json.loads(vcs_bytes, object_pairs_hook=unique_object)
        require(actual["git"]["sha1"] == expected_vcs["commit"]
                and actual.get("path_in_vcs", "") == expected_vcs["path_in_vcs"],
                "archive_vcs_provenance")
        package = tomllib.loads(package_bytes.decode())["package"]
        require(package.get("repository") == expected_vcs["repository"],
                "archive_repository_provenance")
        for path, data in [("Cargo.toml", package_bytes), (".cargo_vcs_info.json", vcs_bytes)]:
            bundle.add(f"declarations/{source['id']}/{path}", data, source["id"], path,
                       sha256(data), "package-provenance")
    if source["kind"] == "crate-archive":
        require(package_bytes is not None, "missing_package_declaration")
        package = tomllib.loads(package_bytes.decode())["package"]
        require(package["name"] == source["name"] and package["version"] == source["version"],
                "archive_package_identity")
        return package


def collect_git(source, checkout, file_map, bundle):
    if checkout is not None:
        revision = subprocess.check_output(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL, text=True,
        ).strip()
        require(revision == source["revision"], "checkout_revision")
    for item in source["files"]:
        key = source["id"] + ":" + item["path"]
        if key in file_map:
            path = pathlib.Path(file_map[key])
        else:
            require(checkout is not None, "missing_git_input")
            path = checkout / item["path"]
        data = verified_file(path, item["sha256"], MAX_NOTICE)
        require(len(data) == item["bytes"], "notice_size")
        if item["kind"] == "source-license-header":
            data = leading_notice(data, item["path"])
            require(bool(data), "source_notice_header")
        destination = (f"headers/{source['id']}/{item['path']}.txt"
                       if item["kind"] == "source-license-header"
                       else f"sources/{source['id']}/{item['path']}")
        bundle.add(destination, data, source["id"],
                   item["path"], item["sha256"], item["kind"])


def validate_inventory(manifest, inventory):
    """Reject new package bytes/features, without interpreting licenses as approval."""
    sources, packages = validate_manifest(manifest)
    require(inventory["target"] == manifest["scope"]["target"], "inventory_target")
    require(inventory["features"] == "workspace-all-features", "inventory_features")
    require(HEX.fullmatch(inventory["lock_sha256"]), "inventory_lock")
    seen = set()
    for item in inventory["packages"]:
        source = item.get("source")
        if source in (None, "workspace"):
            require(item["name"] == "teeport" or item["name"].startswith("teeport-"),
                    "inventory_workspace")
            continue  # Local Teeport licensing is owned by the release package.
        key = item["name"] + "@" + item["version"]
        require(key not in seen, "inventory_duplicate")
        seen.add(key)
        require(key in packages, "inventory_package_unreviewed")
        package = packages[key]
        provenance = sources[package["source"]]
        require("root-linux-all-features" in package["scopes"], "inventory_scope")
        require(sorted(item["features"]) ==
                package["features_by_scope"]["root-linux-all-features"],
                "inventory_features")
        require(item["declared_license"] == package["declared_license"],
                "inventory_license_metadata")
        if source.startswith("registry+"):
            require(provenance["kind"] == "crate-archive"
                    and item["archive_sha256"] == provenance["sha256"],
                    "inventory_source")
        elif source.startswith("git+"):
            require(provenance["kind"] == "git-files"
                    and source.endswith("#" + provenance["revision"])
                    and provenance["repository"] in source, "inventory_source")
        else:
            raise NoticeError("inventory_source")
    expected = {p["id"] for p in packages.values()
                if "root-linux-all-features" in p["scopes"]}
    require(seen == expected, "inventory_coverage")


def materialize(manifest, manifest_dir, destination, archive_dirs=(), archive_map=None,
                checkouts=None, file_map=None, inventory=None):
    sources, packages = validate_manifest(manifest)
    if inventory is not None:
        validate_inventory(manifest, inventory)
    archive_map = archive_map or {}
    checkouts = checkouts or {}
    file_map = file_map or {}
    require(set(archive_map) <= {s["id"] for s in sources.values() if s["kind"] != "git-files"},
            "archive_map_source")
    require(set(checkouts) <= {s["id"] for s in sources.values() if s["kind"] == "git-files"},
            "checkout_source")
    allowed_files = {s["id"] + ":" + f["path"] for s in sources.values()
                     if s["kind"] == "git-files" for f in s["files"]}
    require(set(file_map) <= allowed_files, "file_map_source")
    destination = pathlib.Path(destination)
    require(not destination.exists(), "output_exists")
    with tempfile.TemporaryDirectory(prefix=".teeport-notices-", dir=destination.parent) as temp:
        stage = pathlib.Path(temp) / "bundle"
        stage.mkdir()
        bundle = Bundle(stage)
        for source in sources.values():
            if source["kind"] == "git-files":
                checkout = pathlib.Path(checkouts[source["id"]]) if source["id"] in checkouts else None
                collect_git(source, checkout, file_map, bundle)
            else:
                path = archive_map.get(source["id"])
                if path is None:
                    candidates = [pathlib.Path(d) / source["filename"] for d in archive_dirs]
                    path = next((p for p in candidates if p.is_file()), None)
                require(path is not None, "missing_archive")
                declaration = collect_archive(source, path, bundle)
                if declaration is not None:
                    key = source["name"] + "@" + source["version"]
                    package = packages[key]
                    require(package["declared_license"] == declaration.get("license"),
                            "archive_license_metadata")
                    require(package["declared_license_file"] ==
                            declaration.get("license-file", declaration.get("license_file")),
                            "archive_license_file")
        for supplement in manifest["supplements"]:
            path = pathlib.Path(manifest_dir) / supplement["file"]
            data = verified_file(path, supplement["sha256"], MAX_NOTICE)
            require(len(data) == supplement["bytes"], "supplement_size")
            bundle.add(f"upstream/{supplement['id']}/{supplement['path']}", data,
                       supplement["id"], supplement["path"], supplement["sha256"],
                       supplement["kind"])
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        receipt = {
            "schema": 1, "legal_clearance": False,
            "scope": manifest["scope"], "open_items": manifest["open_items"],
            "checked_inventory_lock": inventory["lock_sha256"] if inventory else None,
            "notice_bytes": bundle.total,
            "files": sorted(bundle.receipts, key=lambda r: r["file"]),
        }
        (stage / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        (stage / "README.txt").write_text(
            "Pinned upstream notice material, not legal or deployment clearance.\n"
            "See manifest.json and receipt.json for provenance, scope and open review items.\n"
            "headers/ contains exact leading source comments, not relicensed source code.\n"
        )
        stage.rename(destination)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=pathlib.Path, default=pathlib.Path(__file__).with_name("manifest.json"))
    parser.add_argument("--archives", type=pathlib.Path, action="append", default=[])
    parser.add_argument("--archive-map", type=pathlib.Path)
    parser.add_argument("--checkout", action="append", default=[], metavar="SOURCE=DIRECTORY")
    parser.add_argument("--file-map", type=pathlib.Path)
    parser.add_argument("--inventory", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    checkouts = {}
    for value in args.checkout:
        source, separator, path = value.partition("=")
        require(separator and source not in checkouts and path, "checkout_argument")
        checkouts[source] = path
    receipt = materialize(
        read_json(args.manifest), args.manifest.parent, args.output, args.archives,
        read_json(args.archive_map) if args.archive_map else {}, checkouts,
        read_json(args.file_map) if args.file_map else {},
        read_json(args.inventory) if args.inventory else None,
    )
    print(f"Materialized {len(receipt['files'])} pinned notice files; legal_clearance=false")


if __name__ == "__main__":
    try:
        main()
    except (NoticeError, OSError, ValueError, KeyError, TypeError, tarfile.TarError,
            subprocess.SubprocessError):
        print("notice_bundle_failed", file=sys.stderr)
        sys.exit(1)
