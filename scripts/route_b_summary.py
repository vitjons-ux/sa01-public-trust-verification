"""Render an archive-independent GitHub Actions summary and enforce workflow outcomes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

try:
    from scripts.openssl_observability import STAGE_NAMES, sanitize_diagnostic
except ModuleNotFoundError:  # Direct ``python scripts/route_b_summary.py`` execution.
    from openssl_observability import STAGE_NAMES, sanitize_diagnostic


def test_counts(path: Path) -> dict[str, int | str]:
    if not path.is_file():
        return {"status": "NOT_RUN", "total": 0, "passed": 0, "failed": 0, "skipped": 0}
    content = path.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"^Ran (\d+) tests? in ", content, re.MULTILINE)
    total = int(match.group(1)) if match else 0
    skipped = len(re.findall(r" \.\.\. skipped(?:\s|\()", content))
    fail_match = re.search(r"^FAILED \(([^)]*)\)", content, re.MULTILINE)
    failed = 0
    if fail_match:
        for _kind, count in re.findall(r"(failures|errors)=(\d+)", " ".join(fail_match.groups())):
            failed += int(count)
    status = "REPORTED" if match and total > 0 else "INCOMPLETE"
    passed = max(0, total - failed - skipped) if match else 0
    return {"status": status, "total": total, "passed": passed, "failed": failed, "skipped": skipped}


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def evidence_fields(path: Path) -> dict[str, str]:
    """Read a simple public evidence record without silently choosing duplicates."""
    fields: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}
    for line in lines:
        key, separator, value = line.partition("=")
        if not separator:
            continue
        if key in fields:
            fields[key] = "AMBIGUOUS_DUPLICATE_FIELD"
        else:
            fields[key] = value
    return fields


def oval_freshness_details(evidence: Path) -> list[str]:
    details = []
    for name in ("cve", "usn"):
        fields = evidence_fields(evidence / f"ubuntu-noble-{name}-oval.txt")
        if not fields:
            details.append(f"- `{name.upper()}`: evidence unavailable.")
            continue
        values = (
            ("schema", fields.get("OVAL_SCHEMA_VERSIONS", "NOT_RECORDED")),
            ("timestamp type", fields.get("GENERATOR_TIMESTAMP_TYPE", "NOT_RECORDED")),
            ("generator timestamp", fields.get("GENERATOR_TIMESTAMP", "NOT_RECORDED")),
            ("UTC interval", fields.get("GENERATION_UTC_INTERVAL", "NOT_RECORDED")),
            ("freshness", fields.get("FRESHNESS", "NOT_RECORDED")),
            ("blocker", fields.get("FRESHNESS_BLOCKER", "NONE_RECORDED")),
        )
        rendered = "; ".join(f"{label}=`{sanitize_diagnostic(value)}`" for label, value in values)
        details.append(f"- `{name.upper()}`: {rendered}.")
    return details


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--tests", type=Path, required=True)
    parser.add_argument("--test-exit", type=int, required=True)
    parser.add_argument("--bridge-exit", type=int, required=True)
    args = parser.parse_args()

    evidence = args.evidence
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        raise SystemExit("GITHUB_STEP_SUMMARY is unavailable")
    journal = load_json(evidence / "stage-execution.json", {"stages": {}})
    stages = journal.get("stages", {})
    gate = {}
    for line in (evidence / "trust-gate-status.txt").read_text(encoding="utf-8", errors="replace").splitlines() if (evidence / "trust-gate-status.txt").is_file() else []:
        if "=" in line:
            key, value = line.split("=", 1)
            gate[key] = value
    tests = test_counts(args.tests)
    runner = "/".join(filter(None, (os.getenv("RUNNER_NAME"), os.getenv("RUNNER_OS"), os.getenv("RUNNER_ARCH"),
                                     os.getenv("ImageOS"), os.getenv("ImageVersion")))) or "UNKNOWN"
    first_blocker = next((name for name in STAGE_NAMES
                          if stages.get(name, {}).get("status") == "FAIL"
                          or str(stages.get(name, {}).get("status", "")).startswith("BLOCKED")
                          or stages.get(name, {}).get("status") == "NOT_ESTABLISHED"), None)
    if first_blocker is None and (evidence / "bridge-diagnostic.txt").is_file():
        first_blocker = "BRIDGE_EXCEPTION_OUTSIDE_RECORDED_STAGE"
    if first_blocker is None:
        first_blocker = next((name for name in STAGE_NAMES if stages.get(name, {}).get("status") == "NOT_RUN"), "NONE")

    lines = [
        "# Route B OpenSSL verification summary",
        "",
        f"- Run ID: `{sanitize_diagnostic(os.getenv('GITHUB_RUN_ID', 'UNKNOWN'))}`",
        f"- Commit SHA: `{sanitize_diagnostic(os.getenv('GITHUB_SHA', 'UNKNOWN'))}`",
        f"- Runner: `{sanitize_diagnostic(runner)}`",
        f"- Tests: `{tests['total']}` total; `{tests['passed']}` PASS; `{tests['failed']}` FAIL; `{tests['skipped']}` SKIPPED; status `{tests['status']}`; exit `{args.test_exit}`",
        f"- First non-passing control: `{first_blocker}`",
        "",
        "## Stage outcomes",
        "",
        "| Stage | Result | Exit | Duration (s) | Objects | Error category | Evidence ID | Not-run reason |",
        "|---|---|---:|---:|---:|---|---|---|",
    ]
    for name in STAGE_NAMES:
        row = stages.get(name, {})
        lines.append("| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |".format(
            name, row.get("status", "NOT_RUN"), row.get("exit_code", ""),
            row.get("duration_seconds", ""), row.get("objects_checked", 0),
            sanitize_diagnostic(row.get("error_category") or ""),
            sanitize_diagnostic(row.get("evidence_id") or ""),
            sanitize_diagnostic(row.get("not_run_reason") or "")))
    lines += ["", "## OVAL freshness detail", ""]
    lines.extend(oval_freshness_details(evidence))
    failing = stages.get(first_blocker, {}) if first_blocker in STAGE_NAMES else {}
    diagnostic_path = evidence / "bridge-diagnostic.txt"
    bridge_diagnostic = diagnostic_path.read_text(encoding="utf-8", errors="replace") if diagnostic_path.is_file() else ""
    bridge_error = next((line.partition("=")[2] for line in bridge_diagnostic.splitlines() if line.startswith("BLOCKER=")), "")
    lines += ["", "## First blocker", "", sanitize_diagnostic(failing.get("diagnostic") or bridge_error or failing.get("not_run_reason") or "No stage blocker recorded.")]
    if failing.get("traceback"):
        lines += ["", "Sanitized traceback:", "", "```text", sanitize_diagnostic(failing["traceback"]), "```"]

    lines += ["", "## Evidence SHA-256", ""]
    evidence_hashes = []
    if evidence.is_dir():
        for file in sorted(p for p in evidence.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
            evidence_hashes.append((file.relative_to(evidence).as_posix(), digest))
            lines.append(f"- `{file.relative_to(evidence).as_posix()}` — `{digest}`")
    if not evidence_hashes:
        lines.append("- No evidence files produced.")

    lines += ["", "## Trust gates", ""]
    for key in ("OPENSSL_RUNTIME_CLOSURE", "OPENSSL_ADVISORY_CLEARANCE", "INDEPENDENT_TRUST_ANCHOR", "OPENSSL_VERIFIER_TRUST", "KMS_PROFILE_STATUS", "KMS_PROFILE_SHA256", "KMS_MATHEMATICAL_VERIFICATION", "KMS_KEY_AUTHORITY", "TUF_TRUST_ANCHOR", "OVAL_CVE_FRESHNESS", "OVAL_USN_FRESHNESS", "COSIGN_EXECUTION"):
        lines.append(f"- `{key}`: `{sanitize_diagnostic(gate.get(key, 'NOT_RUN'))}`")
    lines += ["", f"Bridge exit: `{args.bridge_exit}`. Missing or incomplete evidence remains blocking.", ""]
    Path(summary_path).write_text("\n".join(lines), encoding="utf-8")

    # Preserve failure semantics even though the summary step always runs.
    if args.test_exit != 0 or args.bridge_exit != 0 or tests["status"] != "REPORTED":
        return 1
    if first_blocker != "NONE" or gate.get("OPENSSL_VERIFIER_TRUST") != "PASS":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
