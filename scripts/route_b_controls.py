"""Fail-closed, side-effect-free Route B evidence gates."""
import json
import sys


class GateBlocked(ValueError):
    pass


def parse_osv_batch(request_body, response_body, http_status=200):
    if not isinstance(http_status, int) or http_status < 200 or http_status >= 300:
        raise GateBlocked("OSV_HTTP_FAILURE")
    try:
        query = json.loads(request_body) if isinstance(request_body, (str, bytes)) else request_body
        response = json.loads(response_body) if isinstance(response_body, (str, bytes)) else response_body
    except (ValueError, UnicodeDecodeError, TypeError) as exc:
        raise GateBlocked("OSV_INVALID_JSON") from exc
    if not isinstance(query, dict) or not isinstance(query.get("queries"), list):
        raise GateBlocked("OSV_QUERY_SCHEMA_INVALID")
    if not isinstance(response, dict) or not isinstance(response.get("results"), list):
        raise GateBlocked("OSV_RESPONSE_SCHEMA_INVALID")
    queries, results = query["queries"], response["results"]
    if not queries:
        raise GateBlocked("OSV_EMPTY_INVENTORY")
    if response.get("next_page_token"):
        raise GateBlocked("OSV_PAGINATION_INCOMPLETE")
    if len(queries) != len(results):
        raise GateBlocked("OSV_CARDINALITY_MISMATCH")
    findings = []
    identities = set()
    for index, (item, result) in enumerate(zip(queries, results)):
        if not isinstance(item, dict) or not isinstance(item.get("package"), dict):
            raise GateBlocked(f"OSV_QUERY_INVALID:{index}")
        package = item["package"]
        name, version = package.get("name"), package.get("version", item.get("version"))
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            raise GateBlocked(f"OSV_QUERY_IDENTITY_INVALID:{index}")
        ecosystem = package.get("ecosystem")
        if not isinstance(ecosystem, str) or ecosystem != "Go":
            raise GateBlocked(f"OSV_ECOSYSTEM_INVALID:{index}")
        identity = (ecosystem, name, version)
        if identity in identities:
            raise GateBlocked(f"OSV_DUPLICATE_PACKAGE_VERSION:{index}")
        identities.add(identity)
        if not isinstance(result, dict):
            raise GateBlocked(f"OSV_RESULT_INVALID:{index}")
        if result.get("query_error"):
            raise GateBlocked(f"OSV_QUERY_ERROR:{index}")
        vulns = result.get("vulns", [])
        if not isinstance(vulns, list):
            raise GateBlocked(f"OSV_VULNS_INVALID:{index}")
        for vuln in vulns:
            if not isinstance(vuln, dict) or not isinstance(vuln.get("id"), str) or not vuln["id"]:
                raise GateBlocked(f"OSV_VULNERABILITY_INVALID:{index}")
            findings.append({"package": name, "version": version, "id": vuln["id"]})
    return findings


def security_status(findings):
    return "BLOCKED" if findings else "PASS"


def kms_status(verifier_trusted, signature_valid, key_authority_established):
    if not verifier_trusted:
        return {"execution": "BLOCKED", "mathematical": "NOT_RUN", "key_authority": "NOT_ESTABLISHED", "artifact_trust": "NOT_ACCEPTED"}
    if not signature_valid:
        return {"execution": "RUN", "mathematical": "FAIL", "key_authority": "NOT_ESTABLISHED", "artifact_trust": "NOT_ACCEPTED"}
    return {"execution": "RUN", "mathematical": "PASS", "key_authority": "ESTABLISHED" if key_authority_established else "NOT_ESTABLISHED", "artifact_trust": "ACCEPTED" if key_authority_established else "NOT_ACCEPTED"}


def final_status(required_controls):
    mandatory = {"gh", "kms", "tuf", "dependencies"}
    if not isinstance(required_controls, dict) or set(required_controls) != mandatory:
        return "BLOCKED", 1
    states = set(required_controls.values())
    if "FAIL" in states:
        return "FAIL", 1
    if states.intersection({"BLOCKED", "NOT_RUN", "NOT_ESTABLISHED", "CANCELLED", "SKIPPED"}):
        return "BLOCKED", 1
    if states == {"PASS"}:
        return "PASS", 0
    return "BLOCKED", 1


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--kms":
        result = kms_status(sys.argv[2] == "trusted", sys.argv[3] == "valid", sys.argv[4] == "authorized")
        for key, value in result.items():
            print("KMS_" + key.upper() + "=" + value)
        raise SystemExit(0 if result["mathematical"] == "PASS" else 1)
    if len(sys.argv) == 3 and sys.argv[1] == "--final":
        state, code = final_status(json.loads(sys.argv[2]))
        print("FINAL_STATUS=" + state)
        raise SystemExit(code)
    try:
        findings = parse_osv_batch(open(sys.argv[1], encoding="utf-8").read(), open(sys.argv[2], encoding="utf-8").read())
        print(f"OSV_QUERIED_RESPONSE_VALID=YES OSV_FINDINGS={len(findings)}")
        for item in findings:
            print("OSV_ADVISORY=" + " | ".join((item["package"], item["version"], item["id"])))
        if findings:
            raise SystemExit(42)
    except (GateBlocked, OSError) as exc:
        print(f"OSV_GATE=BLOCKED REASON={exc}", file=sys.stderr)
        raise SystemExit(1)
