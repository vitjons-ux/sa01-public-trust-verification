"""Check the Sigstore artifact.pub target downloaded by a TUF client.

This helper does not implement TUF signature verification. It validates the
target bytes against the targets metadata after the pinned go-tuf client has
successfully refreshed and verified the metadata chain.
"""

from __future__ import annotations

import hashlib
import json
import re
import stat
import sys
from pathlib import Path


class TargetEvidenceError(ValueError):
    """Raised when local target bytes do not match the refreshed TUF record."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON keys instead of silently choosing one value."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise TargetEvidenceError(f"ambiguous JSON evidence contains duplicate key: {key}")
        result[key] = value
    return result


def _read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except TargetEvidenceError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise TargetEvidenceError(f"invalid JSON evidence file: {path.name}") from exc
    if not isinstance(value, dict):
        raise TargetEvidenceError(f"JSON evidence root is not an object: {path.name}")
    return value


def inspect_download(metadata_dir: Path, download_dir: Path) -> dict[str, str | int]:
    """Require one downloaded target whose bytes match refreshed metadata."""
    root_doc = _read_json(metadata_dir / "root.json")
    root = root_doc.get("signed")
    if not isinstance(root, dict) or root.get("_type") != "root":
        raise TargetEvidenceError("current TUF root metadata has an invalid schema")
    root_version = root.get("version")
    if isinstance(root_version, bool) or not isinstance(root_version, int) or root_version < 1:
        raise TargetEvidenceError("current TUF root version is invalid")
    if root.get("consistent_snapshot") is not True:
        raise TargetEvidenceError("current TUF root does not require consistent snapshots")

    targets_doc = _read_json(metadata_dir / "targets.json")
    targets = targets_doc.get("signed")
    if not isinstance(targets, dict) or targets.get("_type") != "targets":
        raise TargetEvidenceError("refreshed targets metadata has an invalid schema")
    target_version = targets.get("version")
    if isinstance(target_version, bool) or not isinstance(target_version, int) or target_version < 1:
        raise TargetEvidenceError("refreshed targets version is invalid")
    target_map = targets.get("targets")
    if not isinstance(target_map, dict):
        raise TargetEvidenceError("refreshed targets role has no target map")
    record = target_map.get("artifact.pub")
    if not isinstance(record, dict):
        raise TargetEvidenceError("artifact.pub is absent from refreshed targets metadata")

    length = record.get("length")
    hashes = record.get("hashes")
    digest = hashes.get("sha256") if isinstance(hashes, dict) else None
    if isinstance(length, bool) or not isinstance(length, int) or length < 1:
        raise TargetEvidenceError("artifact.pub target length is invalid")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise TargetEvidenceError("artifact.pub SHA-256 is missing or invalid")

    # go-tuf prefixes the remote URL with the target hash when consistent
    # snapshots are enabled, but caches the verified target under its logical
    # metadata path locally.
    target_path = download_dir / "artifact.pub"
    try:
        mode = target_path.lstat().st_mode
    except OSError as exc:
        raise TargetEvidenceError("verified artifact.pub download is missing") from exc
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        raise TargetEvidenceError("artifact.pub is not a regular file")

    raw = target_path.read_bytes()
    actual_digest = hashlib.sha256(raw).hexdigest()
    if len(raw) != length:
        raise TargetEvidenceError("artifact.pub byte length differs from refreshed targets metadata")
    if actual_digest != digest:
        raise TargetEvidenceError("artifact.pub SHA-256 differs from refreshed targets metadata")

    return {
        "root_version": root_version,
        "targets_version": target_version,
        "target_length": length,
        "target_sha256": digest,
        "target_filename": target_path.name,
        "targets_metadata_sha256": hashlib.sha256((metadata_dir / "targets.json").read_bytes()).hexdigest(),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: sigstore_tuf_target.py <metadata-dir> <download-dir>", file=sys.stderr)
        return 2
    try:
        evidence = inspect_download(Path(argv[1]), Path(argv[2]))
    except (TargetEvidenceError, OSError) as exc:
        print(f"TUF_TARGET_EVIDENCE=BLOCKED REASON={exc}", file=sys.stderr)
        return 1
    print("TUF_TARGET_BYTES_MATCH_REFRESHED_METADATA=YES")
    print(f"TUF_CURRENT_ROOT_VERSION={evidence['root_version']}")
    print(f"TUF_TARGETS_VERSION={evidence['targets_version']}")
    print(f"TUF_TARGET_LENGTH={evidence['target_length']}")
    print(f"TUF_TARGET_SHA256={evidence['target_sha256']}")
    print(f"TUF_TARGET_LOCAL_FILENAME={evidence['target_filename']}")
    print(f"TUF_TARGETS_METADATA_SHA256={evidence['targets_metadata_sha256']}")
    print("TUF_INITIAL_ROOT_AUTHORITY=NOT_ESTABLISHED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
