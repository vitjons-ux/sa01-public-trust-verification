"""Fail-closed stage journal and safe diagnostics for the public Route B runner."""

from __future__ import annotations

import json
import os
import re
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


STAGE_NAMES = (
    "DEBIAN_METADATA_AUTHENTICATION",
    "UBUNTU_KEYRING_AUTHENTICATION",
    "UBUNTU_INRELEASE_AUTHENTICATION",
    "PACKAGE_INDEX_VERIFICATION",
    "OPENSSL_PACKAGE_VERIFICATION",
    "RUNTIME_DEPENDENCY_RESOLUTION",
    "ELF_STATIC_ANALYSIS",
    "PROVIDER_MODULE_INVENTORY",
    "CONFIGURATION_VERIFICATION",
    "BOUNDED_KMS_PROFILE",
    "OVAL_DOCUMENT_VALIDATION",
    "OVAL_FRESHNESS",
    "OVAL_APPLICABILITY_EVALUATION",
    "ADVISORY_CLEARANCE",
    "INDEPENDENT_TRUST_ANCHOR",
    "FINAL_VERIFIER_GATE",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sanitize_diagnostic(value: str, roots: tuple[str, ...] = ()) -> str:
    """Remove runner paths, URL query values, and common secret-shaped values."""
    text = str(value)
    for root in roots:
        if root:
            text = text.replace(root, "[RUNNER_PATH]")
    text = re.sub(r"(?i)(https?://[^\s?#]+)\?[^\s#]*", r"\1?[REDACTED]", text)
    text = re.sub(
        r"(?i)\b(token|password|secret|authorization|credential|api[_-]?key)\b\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)bearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]", text)
    return text[:12000]


def provider_inventory_status(count: int) -> str:
    return "PASS_PACKAGE_AUTHENTICATED_INVENTORY; RUNTIME_BINDING_NOT_RUN" if count > 0 else "BLOCKED_PROVIDER_INVENTORY_EMPTY"


def _merge_evidence(previous: str | None, current: str | None) -> str | None:
    values = list(dict.fromkeys(part for value in (previous, current) if value for part in value.split(";")))
    return ";".join(values) if values else None


class StageJournal:
    def __init__(self, path: Path):
        self.path = path
        self.current: str | None = None
        self.records: dict[str, dict[str, Any]] = {
            name: {
                "status": "NOT_RUN",
                "started_utc": None,
                "finished_utc": None,
                "exit_code": None,
                "duration_seconds": None,
                "objects_checked": 0,
                "error_category": None,
                "evidence_id": None,
                "attempts": 0,
                "not_run_reason": None,
            }
            for name in STAGE_NAMES
        }
        self._started: dict[str, float] = {}
        self.write()

    def write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps({"stages": self.records}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)

    def start(self, name: str, evidence_id: str | None = None) -> None:
        if name not in self.records:
            raise ValueError("unknown observability stage")
        if self.records[name]["status"] == "STARTED":
            raise ValueError("observability stage is already started")
        self.current = name
        self._started[name] = time.monotonic()
        row = self.records[name]
        row.update(status="STARTED", started_utc=_utc_now(), evidence_id=_merge_evidence(row.get("evidence_id"), evidence_id),
                   attempts=row["attempts"] + 1, not_run_reason=None)
        self.write()

    def finish(self, name: str, result: str, *, objects_checked: int = 0,
               evidence_id: str | None = None, error_category: str | None = None,
               exit_code: int | None = None, diagnostic: str | None = None,
               traceback_text: str | None = None,
               diagnostic_roots: tuple[str, ...] = ()) -> None:
        if self.records[name]["status"] != "STARTED":
            raise ValueError("observability stage was not started")
        row = self.records[name]
        row.update(
            status=result,
            finished_utc=_utc_now(),
            exit_code=exit_code if exit_code is not None else (0 if result.startswith("PASS") else 1),
            duration_seconds=round((row.get("duration_seconds") or 0) + time.monotonic() - self._started.pop(name), 3),
            objects_checked=max(0, int(row.get("objects_checked", 0)) + int(objects_checked)),
            error_category=error_category,
            evidence_id=_merge_evidence(row.get("evidence_id"), evidence_id),
        )
        if diagnostic is not None:
            row["diagnostic"] = sanitize_diagnostic(diagnostic, diagnostic_roots)
        if traceback_text is not None:
            row["traceback"] = sanitize_diagnostic(traceback_text, diagnostic_roots)
        if self.current == name:
            self.current = None
        self.write()

    def not_run(self, name: str, reason: str) -> None:
        if self.records[name]["status"] == "NOT_RUN":
            self.records[name]["not_run_reason"] = sanitize_diagnostic(reason)
            self.write()

    def set_result(self, name: str, result: str, *, objects_checked: int = 0,
                   evidence_id: str | None = None, error_category: str | None = None,
                   exit_code: int | None = None) -> None:
        row = self.records[name]
        row.update(status=result, finished_utc=_utc_now(),
                   exit_code=exit_code if exit_code is not None else (
                       None if result in {"NOT_RUN", "NOT_ESTABLISHED"} else (0 if result.startswith("PASS") else 1)),
                   objects_checked=max(0, int(row.get("objects_checked", 0)) + int(objects_checked)),
                   evidence_id=_merge_evidence(row.get("evidence_id"), evidence_id), error_category=error_category)
        self.write()

    def fail_current(self, exc: BaseException, traceback_text: str, roots: tuple[str, ...]) -> None:
        if self.current is None:
            return
        name = self.current
        row = self.records[name]
        row.update(
            status="FAIL",
            finished_utc=_utc_now(),
            exit_code=1,
            duration_seconds=round(time.monotonic() - self._started.pop(name), 3),
            error_category=type(exc).__name__,
            diagnostic=sanitize_diagnostic(str(exc) or "exception message is empty", roots),
            traceback=sanitize_diagnostic(traceback_text, roots),
        )
        self.current = None
        self.write()
