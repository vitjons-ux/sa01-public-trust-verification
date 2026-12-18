"""Fail-closed gate for official Ubuntu OVAL advisory evidence.

This module deliberately does not interpret OVAL criteria.  Acceptance requires
an independently accepted SCAP/OVAL evaluator result bound to the exact dataset
and runtime inventory; unsupported or incomplete semantics remain blocked.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import xml.etree.ElementTree as ET


class AdvisoryBlocked(ValueError):
    pass


@dataclass(frozen=True)
class DatasetRecord:
    url: str
    retrieved_utc: str
    generated_utc: str
    sha256: str
    authentication: str


def oval_generator_timestamp(document: bytes) -> str:
    """Return the unique OVAL generator timestamp from a definitions document."""
    if not isinstance(document, bytes) or not document:
        raise AdvisoryBlocked("OVAL document is empty or has an invalid type")
    try:
        root = ET.fromstring(document)
    except ET.ParseError as exc:
        raise AdvisoryBlocked("OVAL document XML is malformed") from exc

    def local_name(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    if local_name(root.tag) != "oval_definitions":
        raise AdvisoryBlocked("OVAL document root is not oval_definitions")
    generators = [child for child in root if local_name(child.tag) == "generator"]
    if len(generators) != 1:
        raise AdvisoryBlocked("OVAL document must contain exactly one generator")
    timestamps = [child for child in generators[0] if local_name(child.tag) == "timestamp"]
    if len(timestamps) != 1 or not (timestamps[0].text or "").strip():
        raise AdvisoryBlocked("OVAL generator must contain exactly one nonempty timestamp")
    return timestamps[0].text.strip()


def dataset_status(record: DatasetRecord, *, now: datetime, max_age: timedelta) -> str:
    try:
        retrieved = datetime.fromisoformat(record.retrieved_utc.replace("Z", "+00:00"))
        generated = datetime.fromisoformat(record.generated_utc.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AdvisoryBlocked("OVAL dataset timestamp is missing or malformed") from exc
    if retrieved.tzinfo is None or generated.tzinfo is None:
        raise AdvisoryBlocked("OVAL timestamps must include a timezone")
    if not re.fullmatch(r"[0-9a-f]{64}", record.sha256):
        raise AdvisoryBlocked("OVAL dataset SHA-256 is invalid")
    if not record.url.startswith("https://security-metadata.canonical.com/oval/com.ubuntu.noble."):
        raise AdvisoryBlocked("OVAL dataset source is not the official Noble feed")
    if generated > now + timedelta(minutes=5) or retrieved > now + timedelta(minutes=5):
        raise AdvisoryBlocked("OVAL dataset timestamp is in the future")
    if now - generated > max_age or now - retrieved > max_age:
        raise AdvisoryBlocked("OVAL dataset is stale")
    if record.authentication != "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE":
        raise AdvisoryBlocked("OVAL dataset authentication method is unrecognized")
    return "FRESH_WITH_HTTPS_AUTHENTICATION_LIMITATION"


def require_dataset_set(records: dict[str, DatasetRecord], expected: set[str]) -> None:
    if set(records) != expected or any(not isinstance(item, DatasetRecord) for item in records.values()):
        raise AdvisoryBlocked("one or more required Ubuntu OVAL datasets are missing or duplicated")


def validate_evaluator_result(result: dict | None, *, dataset_hashes: set[str],
                              inventory: set[tuple[str, str, str]],
                              accepted_evaluator_sha256: str | None) -> str:
    if not isinstance(result, dict):
        raise AdvisoryBlocked("accepted OVAL evaluator result is absent")
    digest = result.get("evaluator_sha256")
    if not accepted_evaluator_sha256 or digest != accepted_evaluator_sha256:
        raise AdvisoryBlocked("OVAL evaluator identity is not independently accepted")
    if result.get("dataset_sha256s") != sorted(dataset_hashes):
        raise AdvisoryBlocked("OVAL evaluator result is not bound to the retrieved datasets")
    rows = result.get("evaluated_inventory")
    if not isinstance(rows, list):
        raise AdvisoryBlocked("OVAL evaluation inventory is missing")
    evaluated = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("status") not in {"affected", "not_affected", "unknown", "not_applicable"}:
            raise AdvisoryBlocked("OVAL evaluation row is malformed or has an unknown status")
        key = (row.get("package"), row.get("version"), row.get("architecture"))
        if not all(isinstance(v, str) and v for v in key) or key in evaluated:
            raise AdvisoryBlocked("OVAL evaluation inventory has invalid or duplicate package identity")
        evaluated.add(key)
    if evaluated != inventory:
        raise AdvisoryBlocked("OVAL evaluator did not cover the exact runtime inventory")
    count_fields = ("incomplete_definitions", "unsupported_tests", "unknown_results", "unresolved_applicable_advisories")
    if any(type(result.get(field)) is not int or result[field] < 0 for field in count_fields):
        raise AdvisoryBlocked("OVAL evaluator result counts are missing or malformed")
    if result.get("incomplete_definitions") != 0 or result.get("unsupported_tests") != 0:
        raise AdvisoryBlocked("OVAL evaluation is incomplete or contains unsupported tests")
    if result.get("unknown_results") != 0 or result.get("unresolved_applicable_advisories") != 0:
        raise AdvisoryBlocked("OVAL evaluation leaves unknown or applicable unresolved advisories")
    if any(row["status"] == "unknown" for row in rows):
        raise AdvisoryBlocked("OVAL evaluation contains unknown package status")
    if any(row["status"] == "affected" for row in rows):
        raise AdvisoryBlocked("OVAL evaluation reports at least one affected runtime package")
    advisories = result.get("advisory_records")
    if not isinstance(advisories, list):
        raise AdvisoryBlocked("per-advisory OVAL disposition records are missing")
    known_packages = {(row["package"], row["version"]) for row in rows}
    seen_advisories = set()
    for advisory in advisories:
        if not isinstance(advisory, dict):
            raise AdvisoryBlocked("per-advisory OVAL record is malformed")
        required = ("advisory_id", "package", "actual_version", "fixed_version", "ubuntu_status",
                    "kms_operation_applicability", "evidence", "disposition")
        if any(not isinstance(advisory.get(field), str) or not advisory[field] for field in required):
            raise AdvisoryBlocked("per-advisory OVAL record omits a required field")
        identity = (advisory["advisory_id"], advisory["package"], advisory["actual_version"])
        if identity in seen_advisories or (advisory["package"], advisory["actual_version"]) not in known_packages:
            raise AdvisoryBlocked("per-advisory OVAL record is duplicate or outside exact runtime inventory")
        seen_advisories.add(identity)
        if advisory["disposition"] not in {"RESOLVED_FIXED", "RESOLVED_NOT_APPLICABLE"}:
            raise AdvisoryBlocked("per-advisory OVAL record is unresolved or has an unknown disposition")
    return "PASS"


def verifier_gate(*, package_authenticity: str, runtime_closure: str,
                  advisory_clearance: str, independent_trust_anchor: str) -> str:
    gates = (package_authenticity, runtime_closure, advisory_clearance, independent_trust_anchor)
    return "PASS" if all(value == "PASS" for value in gates) else "BLOCKED"
