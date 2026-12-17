import json
import unittest

from scripts.route_b_controls import GateBlocked, final_status, kms_status, parse_osv_batch, security_status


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
        self.assertEqual(final_status({"artifact": "PASS", "tuf": "NOT_ESTABLISHED"}), ("BLOCKED", 1))

    def test_individual_query_error_blocks(self):
        with self.assertRaises(GateBlocked): parse_osv_batch(payload(), {"results": [{"query_error": {"code": 1}}]})

    def test_invalid_version_mapping_blocks(self):
        q = payload(); q["queries"][0]["package"].pop("version")
        with self.assertRaises(GateBlocked): parse_osv_batch(q, {"results": [{}]})

    def test_cancelled_step_blocks_final(self):
        self.assertEqual(final_status({"artifact": "PASS", "provenance": "CANCELLED"}), ("BLOCKED", 1))

    def test_missing_artifact_blocks_model(self):
        self.assertEqual(final_status({"artifact": "NOT_RUN"}), ("BLOCKED", 1))


if __name__ == "__main__":
    unittest.main()
