"""Offline notice-input tests; SPDX declarations never authorize distribution."""

import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("notice_collection", ROOT / "nix/licenses/collect.py")
notices = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(notices)


class PublishedManifest(unittest.TestCase):
    def setUp(self):
        self.directory = ROOT / "nix/licenses"
        self.manifest = notices.read_json(self.directory / "manifest.json")

    def test_complete_pinned_scope_and_missing_notice_coverage(self):
        sources, packages = notices.validate_manifest(self.manifest)
        self.assertEqual(sum(s["kind"] == "crate-archive" for s in sources.values()), 504)
        self.assertEqual(sum(s["kind"] == "native-archive" for s in sources.values()), 12)
        self.assertEqual(len(packages), 524)
        required = {
            "asn1-rs-impl@0.2.0", "binrw@0.15.2", "binrw_derive@0.15.2",
            "impl-trait-for-tuples@0.2.3", "jsonschema-macros@0.64.0",
            "jsonschema-macros-core@0.64.0", "jsonschema-regex@0.64.0",
            "jsonschema-value@0.64.0", "parity-scale-codec-derive@3.7.5",
            "scale-info-derive@2.11.6", "uuid-simd@0.8.0", "vsimd@0.8.0", "yasna@0.5.2",
        }
        covered = {p["id"] for p in packages.values() if p["supplements"]}
        self.assertEqual(covered, required | {"csbindgen@1.9.3"})
        self.assertEqual(len(self.manifest["supplements"]), 11)
        self.assertIs(self.manifest["scope"]["legal_clearance"], False)

    def test_vendored_notices_are_exact_and_immutable(self):
        for item in self.manifest["supplements"]:
            with self.subTest(item=item["id"]):
                data = (self.directory / item["file"]).read_bytes()
                self.assertEqual(len(data), item["bytes"])
                self.assertEqual(notices.sha256(data), item["sha256"])
                self.assertIn("/" + item["commit"] + "/", item["url"])
                self.assertNotIn("refs/heads", item["url"])
        declaration = next(s for s in self.manifest["supplements"]
                           if "impl-trait-for-tuples@0.2.3" in s["packages"])
        self.assertEqual(declaration["path"], "README.md")
        self.assertEqual(declaration["kind"], "license-declaration")
        self.assertIn(b"Licensed under either of", (self.directory / declaration["file"]).read_bytes())

    def test_compound_mpl_and_mixed_git_declarations_are_not_erased(self):
        sources, packages = notices.validate_manifest(self.manifest)
        self.assertIn("AND", packages["aws-lc-sys@0.47.0"]["declared_license"])
        self.assertEqual(packages["ring@0.17.14"]["declared_license"], "Apache-2.0 AND ISC")
        self.assertEqual(packages["option-ext@0.2.0"]["declared_license"], "MPL-2.0")
        self.assertEqual(packages["cbindgen@0.28.0"]["declared_license"], "MPL-2.0")
        self.assertEqual(packages["cbindgen@0.28.0"]["scopes"], ["native-regorus-linux"])
        self.assertIn("root-linux-all-features", packages["option-ext@0.2.0"]["scopes"])
        git_packages = [p for p in packages.values() if p["source"] == "dstack"]
        self.assertEqual(len(git_packages), 18)
        for package in git_packages:
            self.assertIn(package["declared_license"], ("MIT", "Apache-2.0"))
            self.assertTrue(package["source_spdx_observations"])
        self.assertIn("Apache-2.0", {
            x["expression"] for p in git_packages for x in p["source_spdx_observations"]
        })
        self.assertIn("LICENSE", {f["path"] for f in sources["dstack"]["files"]})
        self.assertIsNone(packages["regorus-ffi@0.2.2"]["declared_license"])
        evidence = {f["path"] for f in sources["native-regorus"]["evidence_files"]}
        self.assertIn("bindings/ffi/src/lib.rs", evidence)
        self.assertIn("bindings/ffi/Cargo.toml", evidence)

    def test_nested_native_and_crypto_notices_are_retained(self):
        sources, _ = notices.validate_manifest(self.manifest)
        paths = lambda key: {n["path"] for n in sources[key]["notices"]}
        self.assertIn("external/perl/Text-Template-1.56/LICENSE", paths("native-openssl"))
        self.assertIn("docs/THANKS", paths("native-curl"))
        self.assertTrue({"COPYING", "Copyright"} <= paths("native-xmlsec"))
        self.assertIn("LICENSES/MIT.txt", paths("native-json"))
        self.assertTrue({"LICENSE", "LICENSE-BoringSSL", "LICENSE-other-bits",
                         "third_party/fiat/LICENSE",
                         "src/polyfill/once_cell/LICENSE-APACHE",
                         "src/polyfill/once_cell/LICENSE-MIT"} <= paths("crate-ring-0.17.14"))
        self.assertTrue({"LICENSE", "aws-lc/LICENSE", "aws-lc/third_party/fiat/LICENSE"}
                        <= paths("crate-aws-lc-sys-0.47.0"))

    def test_no_cache_or_personal_paths_in_public_metadata(self):
        text = json.dumps(self.manifest)
        for prefix in ('"/home/', '"/Users/', '"/tmp/', '"/private/'):
            self.assertNotIn(prefix, text)
        for source in self.manifest["sources"]:
            if source["kind"] == "git-files":
                for item in source["files"]:
                    self.assertFalse(item["path"].startswith("/"))

    def test_reviewed_root_inventory_requires_exact_rustix_stdio_features(self):
        sources, packages = notices.validate_manifest(self.manifest)
        inventory = {
            "target": self.manifest["scope"]["target"],
            "features": "workspace-all-features",
            "lock_sha256": self.manifest["scope"]["root_resolution_sha256"],
            "packages": [],
        }
        for package in packages.values():
            if "root-linux-all-features" not in package["scopes"]:
                continue
            source = sources[package["source"]]
            inventory["packages"].append({
                "name": package["name"], "version": package["version"],
                "source": ("registry+https://github.com/rust-lang/crates.io-index"
                           if source["kind"] == "crate-archive"
                           else "git+" + source["repository"] + "#" + source["revision"]),
                "archive_sha256": source.get("sha256"),
                "declared_license": package["declared_license"],
                "features": list(package["features_by_scope"]["root-linux-all-features"]),
            })
        self.assertEqual(len(inventory["packages"]), 479)
        inventory["packages"].append({"name": "teeport-nvidia-broker", "source": "workspace"})
        rustix = next(p for p in inventory["packages"]
                      if p["name"] == "rustix" and p["version"] == "1.1.6")
        reviewed = ["alloc", "default", "fs", "std", "stdio"]
        self.assertEqual(rustix["features"], reviewed)
        self.assertEqual(packages["rustix@1.1.6"]["features_by_scope"]["native-regorus-linux"],
                         ["alloc", "default", "fs", "std"])
        notices.validate_inventory(self.manifest, inventory)
        for features in [reviewed[:-1], reviewed + ["net"], reviewed + ["process"]]:
            with self.subTest(features=features):
                rustix["features"] = features
                with self.assertRaisesRegex(notices.NoticeError, "inventory_features"):
                    notices.validate_inventory(self.manifest, inventory)
        rustix["features"] = reviewed
        other = next(p for p in inventory["packages"] if p["name"] == "adler2")
        other["features"].append("stdio")
        with self.assertRaisesRegex(notices.NoticeError, "inventory_features"):
            notices.validate_inventory(self.manifest, inventory)


class Materialization(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.archive = self.directory / "fixture-1.0.0.crate"
        self.entries = {
            "Cargo.toml": (
                b'[package]\nname = "fixture"\nversion = "1.0.0"\n'
                b'license = "MPL-2.0"\nrepository = "https://github.com/example/fixture"\n'
            ),
            ".cargo_vcs_info.json": json.dumps({
                "git": {"sha1": "a" * 40}, "path_in_vcs": "fixture",
            }).encode(),
            "LICENSE": b"Original synthetic test notice; not a real license grant.\n",
            "src/lib.rs": (
                b"// Copyright Synthetic Fixture Authors.\n"
                b"// SPDX-License-Identifier: MPL-2.0\n\npub fn example() {}\n"
            ),
        }
        self.manifest = {
            "schema": 1,
            "scope": {
                "target": "x86_64-unknown-linux-gnu", "legal_clearance": False,
                "root_resolution_sha256": "1" * 64, "native_lock_sha256": "2" * 64,
            },
            "open_items": [{"id": "synthetic-review", "packages": [], "detail": "Not approval."}],
            "sources": [{
                "id": "crate-fixture-1.0.0", "kind": "crate-archive",
                "name": "fixture", "version": "1.0.0", "filename": self.archive.name,
                "archive_prefix": "fixture-1.0.0",
                "url": "https://static.crates.io/crates/fixture/fixture-1.0.0.crate",
                "sha256": "0" * 64,
                "notices": [{
                    "path": "LICENSE", "sha256": notices.sha256(self.entries["LICENSE"]),
                    "bytes": len(self.entries["LICENSE"]),
                }],
                "vcs": {
                    "repository": "https://github.com/example/fixture", "commit": "a" * 40,
                    "path_in_vcs": "fixture",
                    "vcs_info_sha256": notices.sha256(self.entries[".cargo_vcs_info.json"]),
                },
            }],
            "packages": [{
                "id": "fixture@1.0.0", "name": "fixture", "version": "1.0.0",
                "source": "crate-fixture-1.0.0", "declared_license": "MPL-2.0",
                "declared_license_file": None, "scopes": ["root-linux-all-features"],
                "features_by_scope": {"root-linux-all-features": ["std"]}, "supplements": [],
            }],
            "supplements": [],
        }
        self.pack()

    def pack(self, extra=None):
        with tarfile.open(self.archive, "w:gz") as tar:
            for name, data in self.entries.items():
                info = tarfile.TarInfo("fixture-1.0.0/" + name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            if extra:
                info, data = extra
                tar.addfile(info, io.BytesIO(data) if data else None)
        self.manifest["sources"][0]["sha256"] = notices.sha256(self.archive.read_bytes())

    def materialize(self, name="output", **kwargs):
        return notices.materialize(self.manifest, self.directory, self.directory / name,
                                   [self.directory], **kwargs)

    def fails(self):
        with self.assertRaises(notices.NoticeError):
            self.materialize()
        self.assertFalse((self.directory / "output").exists())

    def inventory(self):
        return {
            "target": "x86_64-unknown-linux-gnu", "features": "workspace-all-features",
            "lock_sha256": "3" * 64,
            "packages": [{
                "name": "fixture", "version": "1.0.0", "features": ["std"],
                "source": "registry+https://github.com/rust-lang/crates.io-index",
                "archive_sha256": self.manifest["sources"][0]["sha256"],
                "declared_license": "MPL-2.0",
            }],
        }

    def test_original_bytes_receipts_and_nonapproval(self):
        receipt = self.materialize(inventory=self.inventory())
        output = self.directory / "output"
        self.assertIs(receipt["legal_clearance"], False)
        self.assertEqual(receipt["checked_inventory_lock"], "3" * 64)
        self.assertEqual((output / "sources/crate-fixture-1.0.0/LICENSE").read_bytes(),
                         self.entries["LICENSE"])
        header = output / "headers/crate-fixture-1.0.0/src/lib.rs.txt"
        self.assertEqual(header.read_bytes(), self.entries["src/lib.rs"].split(b"pub fn")[0])
        for item in receipt["files"]:
            data = (output / item["file"]).read_bytes()
            self.assertEqual(notices.sha256(data), item["sha256"])
            self.assertEqual(len(data), item["bytes"])

    def test_repeated_collection_is_byte_reproducible(self):
        self.materialize("first")
        self.materialize("second")
        first, second = self.directory / "first", self.directory / "second"
        files = lambda root: {p.relative_to(root): p.read_bytes()
                              for p in root.rglob("*") if p.is_file()}
        self.assertEqual(files(first), files(second))

    def test_changed_archive_and_missing_inputs_deny_without_output(self):
        self.archive.write_bytes(self.archive.read_bytes() + b"changed")
        self.fails()
        self.archive.unlink()
        self.fails()

    def test_notice_hash_and_missing_notice_deny(self):
        self.manifest["sources"][0]["notices"][0]["sha256"] = "f" * 64
        self.fails()
        self.manifest["sources"][0]["notices"][0]["sha256"] = notices.sha256(self.entries["LICENSE"])
        del self.entries["LICENSE"]
        self.pack()
        self.fails()

    def test_actual_archive_commit_and_repository_evidence_are_checked(self):
        for field, value in [("commit", "b" * 40), ("repository", "https://github.com/other/fixture"),
                             ("vcs_info_sha256", "f" * 64), ("path_in_vcs", "elsewhere")]:
            with self.subTest(field=field):
                original = self.manifest["sources"][0]["vcs"][field]
                self.manifest["sources"][0]["vcs"][field] = value
                self.fails()
                self.manifest["sources"][0]["vcs"][field] = original

    def test_license_metadata_cannot_silently_replace_actual_declaration(self):
        self.manifest["packages"][0]["declared_license"] = "MIT"
        self.fails()

    def test_unsafe_or_duplicate_archive_members_deny(self):
        for name, symlink in [("../outside", False), ("LICENSE", False), ("link", True)]:
            info = tarfile.TarInfo("fixture-1.0.0/" + name)
            if symlink:
                info.type = tarfile.SYMTYPE
                info.linkname = "../outside"
                data = None
            else:
                info.size = 1
                data = b"x"
            self.pack(extra=(info, data))
            self.fails()

    def add_supplement(self):
        del self.entries["LICENSE"]
        self.pack()
        self.manifest["sources"][0]["notices"] = []
        self.manifest["packages"][0]["supplements"] = ["upstream-test"]
        data = b"Exact synthetic upstream declaration; no legal approval.\n"
        path = self.directory / "notices/LICENSE"
        path.parent.mkdir()
        path.write_bytes(data)
        self.manifest["supplements"] = [{
            "id": "upstream-test", "repository": "https://github.com/example/fixture",
            "commit": "a" * 40, "path": "LICENSE", "file": "notices/LICENSE",
            "url": "https://raw.githubusercontent.com/example/fixture/" + "a" * 40 + "/LICENSE",
            "sha256": notices.sha256(data), "bytes": len(data), "kind": "license-text",
            "packages": ["fixture@1.0.0"],
        }]
        return path

    def test_supplement_exact_bytes_and_tampering(self):
        path = self.add_supplement()
        receipt = self.materialize("valid")
        self.assertIs(receipt["legal_clearance"], False)
        path.write_bytes(b"changed")
        self.fails()

    def test_supplement_commit_and_url_must_match_published_crate(self):
        self.add_supplement()
        supplement = self.manifest["supplements"][0]
        supplement["commit"] = "b" * 40
        supplement["url"] = supplement["url"].replace("a" * 40, "b" * 40)
        self.fails()
        supplement["commit"] = "a" * 40
        supplement["url"] = supplement["url"].replace("b" * 40, "HEAD")
        self.fails()

    def test_inventory_requires_exact_coverage_features_bytes_and_license(self):
        original = self.inventory()
        notices.validate_inventory(self.manifest, original)
        local = copy.deepcopy(original)
        local["packages"].append({"name": "teeport-fixture", "source": "workspace"})
        notices.validate_inventory(self.manifest, local)
        local["packages"][-1]["name"] = "unreviewed-third-party"
        with self.assertRaises(notices.NoticeError):
            notices.validate_inventory(self.manifest, local)
        changes = [
            lambda x: x["packages"].clear(),
            lambda x: x["packages"][0].update(version="2.0.0"),
            lambda x: x["packages"][0].update(archive_sha256="f" * 64),
            lambda x: x["packages"][0].update(features=["std", "unreviewed"]),
            lambda x: x["packages"][0].update(declared_license="MIT"),
            lambda x: x.update(target="other-target"),
        ]
        for change in changes:
            value = copy.deepcopy(original)
            change(value)
            with self.assertRaises(notices.NoticeError):
                notices.validate_inventory(self.manifest, value)

    def test_no_clearance_flag_and_no_overwriting_output(self):
        self.manifest["scope"]["legal_clearance"] = True
        self.fails()
        self.manifest["scope"]["legal_clearance"] = False
        self.materialize()
        before = (self.directory / "output/receipt.json").read_bytes()
        with self.assertRaises(notices.NoticeError):
            self.materialize()
        self.assertEqual((self.directory / "output/receipt.json").read_bytes(), before)

    def test_consistent_spdx_text_is_not_automatic_legal_approval(self):
        for index, expression in enumerate(["MIT", "GPL-2.0-only", "LicenseRef-Upstream-Review"]):
            self.entries["Cargo.toml"] = (
                '[package]\nname = "fixture"\nversion = "1.0.0"\n'
                f'license = "{expression}"\n'
                'repository = "https://github.com/example/fixture"\n'
            ).encode()
            self.manifest["packages"][0]["declared_license"] = expression
            self.pack()
            receipt = self.materialize("license-" + str(index))
            self.assertIs(receipt["legal_clearance"], False)
            self.assertEqual(receipt["open_items"], self.manifest["open_items"])

    def test_git_file_inputs_are_exact_and_urls_pin_full_commits(self):
        data = b"Exact synthetic git notice.\n"
        path = self.directory / "git-notice"
        path.write_bytes(data)
        source = {
            "id": "git-fixture", "kind": "git-files",
            "repository": "https://github.com/example/fixture", "revision": "b" * 40,
            "files": [{
                "path": "LICENSE", "sha256": notices.sha256(data), "bytes": len(data),
                "kind": "license-text",
                "url": "https://raw.githubusercontent.com/example/fixture/" + "b" * 40 + "/LICENSE",
            }],
        }
        self.manifest["sources"].append(source)
        self.materialize("git-valid", file_map={"git-fixture:LICENSE": str(path)})
        path.write_bytes(b"changed")
        with self.assertRaises(notices.NoticeError):
            self.materialize(file_map={"git-fixture:LICENSE": str(path)})
        self.assertFalse((self.directory / "output").exists())
        source["files"][0]["url"] = source["files"][0]["url"].replace("b" * 40, "main")
        with self.assertRaises(notices.NoticeError):
            notices.validate_manifest(self.manifest)

    def swap_after_verification(self, target, replacement):
        original = notices.verified_file
        calls = []

        def verify(path, expected, maximum):
            snapshot = original(path, expected, maximum)
            if Path(path) == target:
                self.assertEqual(target.stat().st_size, len(replacement))
                target.write_bytes(replacement)
                calls.append(path)
            return snapshot

        return mock.patch.object(notices, "verified_file", side_effect=verify), calls

    def test_git_same_length_swap_consumes_verified_snapshot(self):
        data = b"Original pinned git notice.\n"
        path = self.directory / "git-notice"
        path.write_bytes(data)
        self.manifest["sources"].append({
            "id": "git-fixture", "kind": "git-files",
            "repository": "https://github.com/example/fixture", "revision": "b" * 40,
            "files": [{
                "path": "LICENSE", "sha256": notices.sha256(data), "bytes": len(data),
                "kind": "license-text",
                "url": "https://raw.githubusercontent.com/example/fixture/" + "b" * 40 + "/LICENSE",
            }],
        })
        patch, calls = self.swap_after_verification(path, b"x" * len(data))
        with patch:
            receipt = self.materialize(file_map={"git-fixture:LICENSE": str(path)})
        self.assertEqual(len(calls), 1)
        item = next(r for r in receipt["files"] if r["source"] == "git-fixture")
        self.assertEqual((self.directory / "output" / item["file"]).read_bytes(), data)
        self.assertEqual(item["source_file_sha256"], notices.sha256(data))
        self.assertEqual(item["sha256"], notices.sha256(data))

    def test_supplement_same_length_swap_consumes_verified_snapshot(self):
        path = self.add_supplement()
        data = path.read_bytes()
        patch, calls = self.swap_after_verification(path, b"x" * len(data))
        with patch:
            receipt = self.materialize()
        self.assertEqual(len(calls), 1)
        item = next(r for r in receipt["files"] if r["source"] == "upstream-test")
        self.assertEqual((self.directory / "output" / item["file"]).read_bytes(), data)
        self.assertEqual(item["source_file_sha256"], notices.sha256(data))
        self.assertEqual(item["sha256"], notices.sha256(data))
        self.assertIs(receipt["legal_clearance"], False)

    def test_archive_same_length_swap_parses_verified_snapshot(self):
        def archive_bytes(entries):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                for name, data in entries.items():
                    info = tarfile.TarInfo("fixture-1.0.0/" + name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            return buffer.getvalue()

        original = archive_bytes(self.entries)
        changed = dict(self.entries)
        changed["src/lib.rs"] = changed["src/lib.rs"].replace(b"Copyright", b"Copywrong")
        replacement = archive_bytes(changed)
        self.assertEqual(len(original), len(replacement))
        self.assertNotEqual(original, replacement)
        self.archive.write_bytes(original)
        self.manifest["sources"][0]["sha256"] = notices.sha256(original)
        patch, calls = self.swap_after_verification(self.archive, replacement)
        with patch:
            receipt = self.materialize()
        self.assertEqual(len(calls), 1)
        item = next(r for r in receipt["files"] if r["source_path"] == "src/lib.rs")
        expected = self.entries["src/lib.rs"].split(b"pub fn")[0]
        self.assertEqual((self.directory / "output" / item["file"]).read_bytes(), expected)
        self.assertEqual(item["source_file_sha256"], notices.sha256(self.entries["src/lib.rs"]))
        self.assertEqual(item["sha256"], notices.sha256(expected))

    def test_snapshot_rejects_same_length_mutation_during_read(self):
        original = notices.os.fstat
        inode = self.archive.stat().st_ino
        calls = []

        def mutate(fd):
            if original(fd).st_ino != inode:
                return original(fd)
            calls.append(fd)
            if len(calls) == 2:
                data = self.archive.read_bytes()
                self.archive.write_bytes(b"x" * len(data))
            return original(fd)

        with mock.patch.object(notices.os, "fstat", side_effect=mutate):
            self.fails()
        self.assertEqual(len(calls), 2)

    def test_snapshot_rejects_symlinks_and_parent_path_escapes(self):
        link = self.directory / "linked"
        link.symlink_to(self.archive)
        parent = self.directory / "parent-link"
        parent.symlink_to(self.directory, target_is_directory=True)
        for path in [link, parent / self.archive.name,
                     self.directory / ".." / self.directory.name / self.archive.name]:
            with self.subTest(path=path):
                with self.assertRaises((notices.NoticeError, OSError)):
                    self.materialize(archive_map={"crate-fixture-1.0.0": str(path)})
                self.assertFalse((self.directory / "output").exists())

    def test_snapshot_rejects_nonregular_and_oversized_inputs(self):
        fifo = self.directory / "fifo"
        notices.os.mkfifo(fifo)
        for path, maximum in [(fifo, 100), (self.directory, 100), (self.archive, 1)]:
            with self.subTest(path=path):
                with self.assertRaises((notices.NoticeError, OSError)):
                    notices.verified_file(path, "0" * 64, maximum)

    def test_snapshot_rejects_replacement_during_acquisition(self):
        original = notices.os.fstat
        inode = self.archive.stat().st_ino
        calls = []

        def replace(fd):
            result = original(fd)
            if result.st_ino != inode:
                return result
            calls.append(fd)
            if len(calls) == 2:
                replacement = self.directory / "replacement"
                replacement.write_bytes(self.archive.read_bytes())
                replacement.replace(self.archive)
            return result

        with mock.patch.object(notices.os, "fstat", side_effect=replace):
            self.fails()
        self.assertEqual(len(calls), 2)

    def test_unknown_maps_and_escaping_notice_paths_deny(self):
        with self.assertRaises(notices.NoticeError):
            self.materialize(file_map={"unknown:LICENSE": "absent"})
        with self.assertRaises(notices.NoticeError):
            self.materialize(archive_map={"unknown": "absent"})
        self.manifest["sources"][0]["notices"][0]["path"] = "../outside"
        self.fails()

    def test_duplicate_manifest_members_are_not_hidden(self):
        with self.assertRaises(notices.NoticeError):
            json.loads('{"schema":1,"schema":2}', object_pairs_hook=notices.unique_object)

    def test_exact_perl_c_and_rust_notice_prefixes(self):
        samples = [
            ("source.pl", b"#!/usr/bin/perl\n# Copyright Fixture\n# Original terms.\n\n",
             b"use strict;\n"),
            ("source.c", b"/* Copyright Fixture\n * Original terms.\n */\n\n", b"int x;\n"),
            ("source.rs", b"// Copyright Fixture\n// Original terms.\n\n", b"fn main() {}\n"),
        ]
        for name, header, code in samples:
            self.assertEqual(notices.leading_notice(header + code, name), header)
        self.assertEqual(notices.leading_notice(b"/* Copyright incomplete", "source.c"), b"")
        self.assertEqual(notices.leading_notice(b"// Copyright incomplete", "source.rs", complete=False), b"")


if __name__ == "__main__":
    unittest.main()
