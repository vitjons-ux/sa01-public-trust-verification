from __future__ import annotations

import json
import tempfile
import traceback
import unittest
from pathlib import Path

from scripts.openssl_advisory import AdvisoryBlocked, validate_evaluator_result, verifier_gate
from scripts.openssl_observability import StageJournal, provider_inventory_status
from scripts.openssl_runtime import ElfInfo, RuntimeBlocked, RuntimeFile, resolve_static_graph, select_dependency_graph


def compare(left: str, right: str) -> int:
    return (left > right) - (left < right)


def package(name: str, version: str = "1", *, depends: str = "", sha: str = "a" * 64) -> dict[str, str]:
    return {"Package": name, "Version": version, "Architecture": "amd64",
            "Filename": f"pool/{name}.deb", "SHA256": sha, "Depends": depends, "Pre-Depends": ""}


class RouteBRecoveryControls(unittest.TestCase):
    def test_empty_exception_message_has_useful_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = StageJournal(Path(tmp) / "stages.json")
            journal.start("DEBIAN_METADATA_AUTHENTICATION")
            journal.fail_current(ValueError(""), traceback.format_exc(), ())
            row = json.loads((Path(tmp) / "stages.json").read_text())["stages"]["DEBIAN_METADATA_AUTHENTICATION"]
            self.assertEqual(row["status"], "FAIL")
            self.assertEqual(row["diagnostic"], "exception message is empty")

    def test_missing_required_dependency_blocks(self):
        root = package("openssl", depends="missing-lib (>= 1)")
        with self.assertRaises(RuntimeBlocked):
            select_dependency_graph(roots=[root], indexes={"noble-security": [root]}, compare=compare)

    def test_dependency_library_version_conflict_blocks(self):
        root_a = package("root-a", depends="shared-lib (= 1)")
        root_b = package("root-b", depends="shared-lib (= 2)")
        lib1, lib2 = package("shared-lib", "1"), package("shared-lib", "2", sha="b" * 64)
        with self.assertRaises(RuntimeBlocked):
            select_dependency_graph(roots=[root_a, root_b],
                                    indexes={"noble-security": [root_a, root_b, lib1, lib2]}, compare=compare)

    def test_unknown_package_version_blocks(self):
        with self.assertRaises(RuntimeBlocked):
            select_dependency_graph(roots=[package("openssl", "99")],
                                    indexes={"noble-security": [package("openssl", "1")]}, compare=compare)

    def test_missing_provider_blocks_inventory(self):
        self.assertEqual(provider_inventory_status(0), "BLOCKED_PROVIDER_INVENTORY_EMPTY")

    def test_unauthenticated_package_record_blocks(self):
        root = package("openssl")
        bad = package("openssl", sha="")
        with self.assertRaises(RuntimeBlocked):
            select_dependency_graph(roots=[root], indexes={"noble-security": [bad]}, compare=compare)

    def test_incomplete_oval_dataset_set_blocks(self):
        from scripts.openssl_advisory import require_dataset_set
        with self.assertRaises(AdvisoryBlocked):
            require_dataset_set({}, {"cve", "usn"})

    def test_unsupported_oval_semantics_blocks(self):
        result = {"evaluator_sha256": "e" * 64, "dataset_sha256s": ["d" * 64],
                  "evaluated_inventory": [{"package": "openssl", "version": "1", "architecture": "amd64", "status": "not_affected"}],
                  "incomplete_definitions": 0, "unsupported_tests": 1, "unknown_results": 0,
                  "unresolved_applicable_advisories": 0, "advisory_records": []}
        with self.assertRaises(AdvisoryBlocked):
            validate_evaluator_result(result, dataset_hashes={"d" * 64},
                                      inventory={("openssl", "1", "amd64")}, accepted_evaluator_sha256="e" * 64)

    def test_applicable_unfixed_cve_blocks(self):
        result = {"evaluator_sha256": "e" * 64, "dataset_sha256s": ["d" * 64],
                  "evaluated_inventory": [{"package": "openssl", "version": "1", "architecture": "amd64", "status": "affected"}],
                  "incomplete_definitions": 0, "unsupported_tests": 0, "unknown_results": 0,
                  "unresolved_applicable_advisories": 1, "advisory_records": []}
        with self.assertRaises(AdvisoryBlocked):
            validate_evaluator_result(result, dataset_hashes={"d" * 64},
                                      inventory={("openssl", "1", "amd64")}, accepted_evaluator_sha256="e" * 64)

    def test_one_failed_trust_gate_blocks(self):
        self.assertEqual(verifier_gate(package_authenticity="PASS", runtime_closure="PASS",
                                       advisory_clearance="PASS", independent_trust_anchor="NOT_ESTABLISHED"), "BLOCKED")

    def test_diagnostic_is_persisted_after_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stages.json"
            journal = StageJournal(path)
            journal.start("PACKAGE_INDEX_VERIFICATION")
            journal.fail_current(RuntimeError("HTTP 502 from public mirror"), "RuntimeError: HTTP 502", ())
            row = json.loads(path.read_text())["stages"]["PACKAGE_INDEX_VERIFICATION"]
            self.assertEqual(row["error_category"], "RuntimeError")
            self.assertIn("HTTP 502", row["diagnostic"])

    def test_incomplete_closure_cannot_pass_final_gate(self):
        self.assertEqual(verifier_gate(package_authenticity="PASS", runtime_closure="BLOCKED",
                                       advisory_clearance="PASS", independent_trust_anchor="PASS"), "BLOCKED")

    def test_provider_modules_and_their_dependencies_are_in_static_graph(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = {
                "openssl": root / "usr/bin/openssl",
                "loader": root / "lib64/ld-linux-x86-64.so.2",
                "provider": root / "usr/lib/ossl-modules/default.so",
                "provider_lib": root / "usr/lib/x86_64-linux-gnu/libprovider-dep.so",
            }
            for path in paths.values():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.name.encode())
            inventory = [RuntimeFile(path, "fixture", "1", hashlib.sha256(path.read_bytes()).hexdigest(), True)
                         for path in paths.values()]
            info = {
                paths["openssl"].resolve(): ElfInfo("ELF64", "Advanced Micro Devices X86-64",
                                                    "/lib64/ld-linux-x86-64.so.2", (), (), ()),
                paths["loader"].resolve(): ElfInfo("ELF64", "Advanced Micro Devices X86-64", None, (), (), ()),
                paths["provider"].resolve(): ElfInfo("ELF64", "Advanced Micro Devices X86-64", None,
                                                     ("libprovider-dep.so",), (), ()),
                paths["provider_lib"].resolve(): ElfInfo("ELF64", "Advanced Micro Devices X86-64", None, (), (), ()),
            }
            graph = resolve_static_graph(root=root, executable=paths["openssl"],
                                         interpreter="/lib64/ld-linux-x86-64.so.2",
                                         library_dirs=("/usr/lib/x86_64-linux-gnu",), files=inventory,
                                         additional_roots=(paths["provider"],), inspect=lambda path: info[path.resolve()])
            self.assertIn("usr/lib/ossl-modules/default.so", {row["path"] for row in graph})
            self.assertIn("usr/lib/x86_64-linux-gnu/libprovider-dep.so", {row["path"] for row in graph})


if __name__ == "__main__":
    unittest.main()
