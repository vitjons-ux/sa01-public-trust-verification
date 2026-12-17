import json
import lzma
import unittest

from scripts.route_b_controls import GateBlocked, final_status, kms_status, parse_osv_batch, security_status
from scripts.openssl_trust_bridge import (DEBIAN_TRIXIE_MAX_AGE_HOURS, EvidenceBlocked, cleartext_body, package_stanzas,
                                          release_sha256_entries, select_package, validate_gpgv_status)


def payload(n=1):
    return {"queries": [{"package": {"name": f"mod{i}", "version": "1.0.0", "ecosystem": "Go"}} for i in range(n)]}


class RouteBControls(unittest.TestCase):
    def test_t01_fewer_results_block(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(2), {"results": [{}]})

    def test_t02_more_results_block(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(), {"results": [{}, {}]})

    def test_t03_invalid_json_block(self):
        with self.assertRaises(GateBlocked): parse_osv_batch("{", "{}")

    def test_t04_http_failure_block(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(), {"results": [{}]}, 503)

    def test_t05_missing_results_block(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(), {})

    def test_t06_bad_result_type_block(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(), {"results": [None]})

    def test_t07_clean_complete_batch(self):
        self.assertEqual(parse_osv_batch(payload(), {"results": [{}]}), [])
        self.assertEqual(security_status([]), "PASS")

    def test_t08_vulnerability_blocks_security(self):
        findings = parse_osv_batch(payload(), {"results": [{"vulns": [{"id": "GO-1"}]}]})
        self.assertEqual(security_status(findings), "BLOCKED")

    def test_t09_cosign_block_does_not_prevent_kms_check(self):
        self.assertEqual(kms_status(True, True, False)["mathematical"], "PASS")

    def test_t10_untrusted_kms_verifier_blocks(self):
        self.assertEqual(kms_status(False, True, False)["execution"], "BLOCKED")

    def test_t11_signature_pass_without_key_authority(self):
        state = kms_status(True, True, False)
        self.assertEqual((state["mathematical"], state["key_authority"], state["artifact_trust"]), ("PASS", "NOT_ESTABLISHED", "NOT_ACCEPTED"))

    def test_t12_incomplete_controls_block_final(self):
        self.assertEqual(final_status({"gh": "PASS", "kms": "NOT_RUN", "tuf": "NOT_ESTABLISHED", "dependencies": "BLOCKED"}), ("BLOCKED", 1))

    def test_individual_query_error_blocks(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(), {"results": [{"query_error": {"code": 1}}]})

    def test_invalid_version_mapping_blocks(self):
        q = payload(); q["queries"][0]["package"].pop("version")
        with self.assertRaises(GateBlocked): parse_osv_batch(q, {"results": [{}]})

    def test_cancelled_step_blocks_final(self):
        self.assertEqual(final_status({"gh": "PASS", "kms": "PASS", "tuf": "PASS", "dependencies": "CANCELLED"}), ("BLOCKED", 1))

    def test_missing_artifact_blocks_model(self):
        self.assertEqual(final_status({"gh": "NOT_RUN", "kms": "NOT_RUN", "tuf": "NOT_RUN", "dependencies": "NOT_RUN"}), ("BLOCKED", 1))

    def test_empty_inventory_blocks(self):
        with self.assertRaises(GateBlocked): parse_osv_batch({"queries": []}, {"results": []})

    def test_unfinished_pagination_blocks(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(), {"results": [{}], "next_page_token": "next"})

    def test_missing_ecosystem_blocks(self):
        q = payload(); q["queries"][0]["package"].pop("ecosystem")
        with self.assertRaises(GateBlocked): parse_osv_batch(q, {"results": [{}]})

    def test_unknown_ecosystem_blocks(self):
        q = payload(); q["queries"][0]["package"]["ecosystem"] = "Unknown"
        with self.assertRaises(GateBlocked): parse_osv_batch(q, {"results": [{}]})

    def test_duplicate_ecosystem_name_version_blocks(self):
        q = payload(2); q["queries"][1]["package"]["name"] = q["queries"][0]["package"]["name"]
        with self.assertRaises(GateBlocked): parse_osv_batch(q, {"results": [{}, {}]})

    def test_missing_final_status_blocks(self):
        self.assertEqual(final_status({"gh": "PASS", "kms": "PASS", "tuf": "PASS"}), ("BLOCKED", 1))

    def test_debian_job_checks_out_and_uses_shared_helper(self):
        from pathlib import Path
        workflow = Path(".github/workflows/route-b-linux.yml").read_text(encoding="utf-8")
        self.assertGreaterEqual(workflow.count("python3 scripts/route_b_controls.py"), 3)
        debian = workflow.split("  debian-cosign-evidence:", 1)[1]
        self.assertIn("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", debian)

    def test_workflow_calls_shared_kms_and_final_functions(self):
        from pathlib import Path
        workflow = Path(".github/workflows/route-b-linux.yml").read_text(encoding="utf-8")
        self.assertIn("route_b_controls.py --kms", workflow)
        self.assertIn("route_b_controls.py --final", workflow)

    def test_main_push_runs_linux_only(self):
        from pathlib import Path
        workflow = Path(".github/workflows/route-b-linux.yml").read_text(encoding="utf-8")
        self.assertIn("branches: [main]", workflow)
        self.assertIn("github.event_name != 'push' && github.event.inputs.workstream != 'linux'", workflow)

    def test_debian_to_ubuntu_bridge_is_the_openssl_workflow_entrypoint(self):
        from pathlib import Path
        workflow = Path(".github/workflows/route-b-openssl.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/openssl_trust_bridge.py", workflow)
        self.assertIn("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", workflow)
        self.assertNotIn("openssl dgst", workflow)
        self.assertNotIn("cosign ", workflow)

    def test_clear_signed_release_body_extraction(self):
        value = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
                 "Suite: noble\nCodename: noble\n\n"
                 "-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n")
        self.assertEqual(cleartext_body(value.encode()), "Suite: noble\nCodename: noble\n")

    def test_release_sha256_duplicate_path_blocks(self):
        release = "SHA256:\n " + "a" * 64 + " 10 main/binary-amd64/Packages.xz\n " + "b" * 64 + " 10 main/binary-amd64/Packages.xz\nMD5Sum:\n"
        with self.assertRaises(EvidenceBlocked):
            release_sha256_entries(release)

    def test_signed_package_index_selects_exact_keyring_record(self):
        source = ("Package: ubuntu-keyring\nVersion: 2023.11.28.1-0.2\nArchitecture: all\n"
                  "Filename: pool/main/u/ubuntu-keyring/ubuntu-keyring_2023.11.28.1-0.2_all.deb\n"
                  "SHA256: " + "a" * 64 + "\n\n")
        entries = package_stanzas(lzma.compress(source.encode()))
        selected = select_package(entries, "ubuntu-keyring", "2023.11.28.1-0.2", "all")
        self.assertEqual(selected["SHA256"], "a" * 64)

    def test_duplicate_exact_package_records_block(self):
        record = {"Package": "openssl", "Version": "3.0.13-0ubuntu3.18", "Architecture": "amd64",
                  "Filename": "pool/main/o/openssl/openssl.deb", "SHA256": "a" * 64}
        with self.assertRaises(EvidenceBlocked):
            select_package([record, dict(record)], "openssl", "3.0.13-0ubuntu3.18", "amd64")

    def test_pinned_gpgv_signatures_pass(self):
        fprs = ("A" * 40, "B" * 40)
        output = f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fprs[0]}\n[GNUPG:] VALIDSIG {fprs[1]} 2026-01-01 1 0 4 0 22 8 01 {fprs[1]}\n"
        result = validate_gpgv_status(output, 0, fprs)
        self.assertEqual(result["valid_pinned_signatures"], 2)
        self.assertEqual(result["ignored_unknown_signatures"], 0)

    def test_unknown_additional_gpgv_signature_is_limited_not_trusted(self):
        fprs = ("A" * 40, "B" * 40)
        output = (f"[GNUPG:] ERRSIG 6ED0E7B82643E131 1 8 01 1795252580 9 4CB50190207B4758A3F73A796ED0E7B82643E131\n"
                  "[GNUPG:] NO_PUBKEY 6ED0E7B82643E131\n"
                  f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fprs[0]}\n"
                  f"[GNUPG:] VALIDSIG {fprs[1]} 2026-01-01 1 0 4 0 22 8 01 {fprs[1]}\n")
        result = validate_gpgv_status(output, 2, fprs)
        self.assertEqual(result["ignored_unknown_signatures"], 1)

    def test_missing_pinned_gpgv_signature_blocks(self):
        fpr = "A" * 40
        output = f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fpr}\n"
        with self.assertRaises(EvidenceBlocked):
            validate_gpgv_status(output, 0, (fpr, "B" * 40))

    def test_bad_gpgv_signature_blocks_even_with_pinned_signatures(self):
        fprs = ("A" * 40, "B" * 40)
        output = (f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fprs[0]}\n"
                  f"[GNUPG:] VALIDSIG {fprs[1]} 2026-01-01 1 0 4 0 22 8 01 {fprs[1]}\n"
                  f"[GNUPG:] BADSIG {'D' * 16} Invalid signature\n")
        with self.assertRaises(EvidenceBlocked):
            validate_gpgv_status(output, 1, fprs)

    def test_debian_stable_without_valid_until_uses_finite_max_age(self):
        self.assertEqual(DEBIAN_TRIXIE_MAX_AGE_HOURS, 720)


if __name__ == "__main__":
    unittest.main()
