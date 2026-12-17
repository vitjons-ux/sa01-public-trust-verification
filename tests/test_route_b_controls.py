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


if __name__ == "__main__":
    unittest.main()
