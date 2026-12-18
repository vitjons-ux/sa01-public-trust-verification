"""Acquire and verify the public Debian-to-Ubuntu archive trust bridge.

This script intentionally does not execute OpenSSL, Cosign, or any package
maintainer script. It runs only in the explicitly authorized GitHub runner.
"""

from __future__ import annotations

import argparse
import functools
import lzma
import os
import re
import shutil
import subprocess
import sys
import tempfile
import traceback
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path

try:
    from scripts.openssl_advisory import (AdvisoryBlocked, DatasetRecord, dataset_status,
                                          oval_document_metadata, timestamp_utc_interval,
                                          verifier_gate)
    from scripts.openssl_observability import STAGE_NAMES, StageJournal, provider_inventory_status, sanitize_diagnostic
    from scripts.openssl_profile import bounded_kms_profile_evidence
    from scripts.openssl_runtime import (RuntimeBlocked, RuntimeFile, inspect_elf,
                                         materialize_authenticated_directory_symlink,
                                         resolve_static_graph, select_dependency_graph, verify_configuration)
except ModuleNotFoundError:  # Direct ``python scripts/openssl_trust_bridge.py`` execution.
    from openssl_advisory import (AdvisoryBlocked, DatasetRecord, dataset_status,
                                  oval_document_metadata, timestamp_utc_interval,
                                  verifier_gate)
    from openssl_observability import STAGE_NAMES, StageJournal, provider_inventory_status, sanitize_diagnostic
    from openssl_profile import bounded_kms_profile_evidence
    from openssl_runtime import (RuntimeBlocked, RuntimeFile, inspect_elf,
                                 materialize_authenticated_directory_symlink,
                                 resolve_static_graph, select_dependency_graph, verify_configuration)


DEBIAN_BASE = "https://deb.debian.org/debian"
DEBIAN_FTP_KEYS = "https://ftp-master.debian.org/keys"
UBUNTU_BASE = "https://archive.ubuntu.com/ubuntu"
UBUNTU_SECURITY = "https://security.ubuntu.com/ubuntu"
DEBIAN_ARCHIVE_FPR = "04B54C3CDCA79751B16BC6B5225629DF75B188BD"
DEBIAN_STABLE_FPR = "41587F7DB8C774BCCF131416762F67A0B2C39DE4"
DEBIAN_ARCHIVE_KEY_SHA256 = "6f1d277429dd7ffedcc6f8688a7ad9a458859b1139ffa026d1eeaadcbffb0da7"
UBUNTU_ARCHIVE_FPR = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
UBUNTU_KEYRING_VERSION = "2023.11.28.1-0.2"
OPENSSL_MIN_VERSION = "3.0.13-0ubuntu3.18"
DEBIAN_TRIXIE_MAX_AGE_HOURS = 30 * 24


class EvidenceBlocked(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return sha256(data).hexdigest()


def write_sha256_manifest(evidence: Path) -> int:
    """Hash every finalized evidence file exactly once, excluding the manifest itself."""
    files = sorted(path for path in evidence.rglob("*") if path.is_file() and path.name != "SHA256SUMS")
    manifest = evidence / "SHA256SUMS"
    manifest.write_text("".join(
        f"{sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(evidence).as_posix()}\n"
        for path in files), encoding="utf-8")
    return len(files)


def cleartext_body(data: bytes) -> str:
    text = data.decode("utf-8", errors="strict")
    start = text.find("-----BEGIN PGP SIGNED MESSAGE-----")
    if start < 0:
        raise EvidenceBlocked("InRelease is not clear-signed")
    body_start = text.find("\n\n", start)
    end = text.find("\n-----BEGIN PGP SIGNATURE-----", body_start)
    if body_start < 0 or end < 0:
        raise EvidenceBlocked("malformed clear-signed InRelease")
    body = text[body_start + 2 : end]
    return body.replace("=-", "-")


def release_sha256_entries(release_body: str) -> dict[str, str]:
    lines = release_body.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == "SHA256:") + 1
    except StopIteration as exc:
        raise EvidenceBlocked("Release has no SHA256 section") from exc
    result: dict[str, str] = {}
    for line in lines[start:]:
        if not line[:1].isspace():
            break
        fields = line.split()
        if len(fields) != 3 or not re.fullmatch(r"[0-9a-fA-F]{64}", fields[0]):
            raise EvidenceBlocked("malformed Release SHA256 row")
        path = fields[2]
        if path in result:
            raise EvidenceBlocked("duplicate Release SHA256 path")
        result[path] = fields[0].lower()
    return result


def package_stanzas(package_index: bytes) -> list[dict[str, str]]:
    text = lzma.decompress(package_index).decode("utf-8", errors="strict")
    entries: list[dict[str, str]] = []
    for raw in re.split(r"\n\s*\n", text.strip()):
        fields: dict[str, str] = {}
        current = ""
        for line in raw.splitlines():
            if line[:1].isspace():
                if current:
                    fields[current] += "\n" + line.strip()
                continue
            key, sep, value = line.partition(":")
            if not sep:
                raise EvidenceBlocked("malformed Packages stanza")
            if key in fields:
                raise EvidenceBlocked("duplicate Packages field")
            fields[key] = value.strip()
            current = key
        entries.append(fields)
    return entries


def select_package(entries: list[dict[str, str]], name: str, version: str, arch: str) -> dict[str, str]:
    matches = [p for p in entries if p.get("Package") == name and p.get("Version") == version and p.get("Architecture") == arch]
    if len(matches) != 1:
        raise EvidenceBlocked(f"expected one {name} {version} {arch} Packages record; got {len(matches)}")
    item = matches[0]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", item.get("SHA256", "")) or not item.get("Filename"):
        raise EvidenceBlocked(f"incomplete authenticated package record for {name}")
    return item


def pinned_signing_key_status(colon_listing: str, fingerprint: str) -> dict[str, str]:
    current: dict[str, str] | None = None
    for line in colon_listing.splitlines():
        fields = line.split(":")
        if fields[0] == "pub":
            current = {"validity": fields[1], "bits": fields[2], "algorithm": fields[3],
                       "created": fields[5], "expires": fields[6],
                       "capabilities": fields[11] if len(fields) > 11 else ""}
        elif fields[0] in {"sub", "sec"}:
            current = None
        elif fields[0] == "fpr" and current is not None and len(fields) > 9 and fields[9].upper() == fingerprint:
            try:
                expires = int(current["expires"]) if current["expires"] else 0
                bits = int(current["bits"])
            except ValueError as exc:
                raise EvidenceBlocked("pinned Debian signing key metadata is malformed") from exc
            algorithm_ok = (current["algorithm"] == "1" and bits >= 3072) or (current["algorithm"] == "22" and bits >= 255)
            if current["validity"] in {"r", "e", "d"} or (expires and expires <= int(datetime.now(timezone.utc).timestamp())):
                raise EvidenceBlocked("pinned Debian signing key is revoked, disabled, or expired")
            if not algorithm_ok or "s" not in current["capabilities"].lower():
                raise EvidenceBlocked("pinned Debian signing key algorithm, size, or usage is unacceptable")
            return {"fingerprint": fingerprint, "validity": current["validity"], "bits": current["bits"],
                    "algorithm": current["algorithm"], "created": current["created"],
                    "expires": current["expires"] or "NO_EXPIRY", "capabilities": current["capabilities"],
                    "revocation_status": "NOT_REVOKED_IN_FETCHED_KEYRING; EXTERNAL_STATUS_NOT_ESTABLISHED"}
    raise EvidenceBlocked("pinned Debian signing fingerprint is not a primary key in fetched key material")


def fetch(url: str, target: Path) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "SA01-public-trust-verification/1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        if response.status != 200:
            raise EvidenceBlocked(f"HTTP {response.status}: {url}")
        data = response.read()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return data


def run_checked(args: list[str], log: Path, *, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, env=env)
    output = proc.stdout
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(output, encoding="utf-8")
    if proc.returncode != 0:
        raise EvidenceBlocked(f"command failed ({proc.returncode}): {Path(args[0]).name}")
    return output


def validate_gpgv_status(output: str, returncode: int, expected_fingerprints: tuple[str, ...]) -> dict[str, int]:
    """Require every pinned signer to be valid; tolerate only unrelated unknown signatures."""
    statuses = [line.split() for line in output.splitlines() if line.startswith("[GNUPG:] ")]
    fatal_tags = {"BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_SIG", "NODATA", "BADARMOR", "KEYREVOKED"}
    if any(len(parts) > 1 and parts[1] in fatal_tags for parts in statuses):
        raise EvidenceBlocked("gpgv reported a bad, expired, revoked, or malformed signature")

    valid_primaries = {
        parts[-1].upper()
        for parts in statuses
        if len(parts) >= 3 and parts[1] == "VALIDSIG" and re.fullmatch(r"[0-9A-Fa-f]{40,64}", parts[-1])
    }
    missing = {parts[2].upper() for parts in statuses if len(parts) >= 3 and parts[1] == "NO_PUBKEY"}
    errored = {parts[2].upper() for parts in statuses if len(parts) >= 3 and parts[1] == "ERRSIG"}
    if errored != missing:
        raise EvidenceBlocked("gpgv reported an unverifiable signature beyond an unknown-key signature")
    if returncode not in ({0} if not missing else {2}):
        raise EvidenceBlocked(f"gpgv returned unexpected exit code {returncode}")
    absent = set(expected_fingerprints) - valid_primaries
    if absent:
        raise EvidenceBlocked("expected signing fingerprints lack valid signatures: " + ",".join(sorted(absent)))
    return {"gpgv_exit_code": returncode, "valid_pinned_signatures": len(expected_fingerprints),
            "ignored_unknown_signatures": len(missing)}


def validate_release_freshness(values: dict[str, str], label: str, now: datetime,
                               max_age_hours: int | None) -> None:
    if not values.get("Date"):
        raise EvidenceBlocked(f"{label} has no Release Date")
    date = parsedate_to_datetime(values["Date"])
    if date.tzinfo is None:
        raise EvidenceBlocked(f"{label} Release Date has no timezone")
    if date > now + timedelta(minutes=5):
        raise EvidenceBlocked(f"{label} is future-dated")
    until = values.get("Valid-Until")
    if until:
        expiry = parsedate_to_datetime(until)
        if expiry.tzinfo is None or now > expiry:
            raise EvidenceBlocked(f"{label} is expired or has an invalid Valid-Until")
    elif max_age_hours is not None and now - date > timedelta(hours=max_age_hours):
        raise EvidenceBlocked(f"{label} lacks Valid-Until and exceeds freshness window")


def verify_release(url: str, keyring: Path, expected_fingerprints: tuple[str, ...],
                   evidence: Path, label: str, expected_suite: str, expected_codename: str,
                   max_age_hours: int | None = 24) -> tuple[bytes, str]:
    data = fetch(url, evidence / f"{label}-InRelease")
    proc = subprocess.run(["gpgv", "--status-fd=1", "--keyring", str(keyring), str(evidence / f"{label}-InRelease")],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    output = proc.stdout
    (evidence / f"{label}-gpgv.txt").write_text(output, encoding="utf-8")
    try:
        evaluation = validate_gpgv_status(output, proc.returncode, expected_fingerprints)
    except EvidenceBlocked as exc:
        raise EvidenceBlocked(f"{label}: {exc}") from exc
    (evidence / f"{label}-gpgv-evaluation.txt").write_text(
        "\n".join(f"{key.upper()}={value}" for key, value in evaluation.items()) + "\nPINNED_SIGNATURES_VALID=TRUE\n",
        encoding="utf-8")
    body = cleartext_body(data)
    values = {m.group(1): m.group(2).strip() for m in re.finditer(r"^(Date|Valid-Until|Suite|Codename):\s*(.+)$", body, re.M)}
    if values.get("Suite") != expected_suite or values.get("Codename") != expected_codename:
        raise EvidenceBlocked(f"{label} suite/codename identity mismatch")
    validate_release_freshness(values, label, datetime.now(timezone.utc), max_age_hours)
    (evidence / f"{label}-release-fields.txt").write_text(
        "\n".join(f"{k}={values.get(k, 'ABSENT')}" for k in ("Suite", "Codename", "Date", "Valid-Until")) + "\n",
        encoding="utf-8")
    return data, body


def authenticated_index(base: str, body: str, relative_path: str, evidence: Path, label: str) -> bytes:
    hashes = release_sha256_entries(body)
    expected = hashes.get(relative_path)
    if not expected:
        raise EvidenceBlocked(f"signed Release lacks index {relative_path}")
    data = fetch(f"{base.rstrip('/')}/{relative_path}", evidence / f"{label}-Packages.xz")
    actual = sha256_bytes(data)
    (evidence / f"{label}-Packages-index.sha256").write_text(
        f"EXPECTED={expected}\nACTUAL={actual}\nMATCH={str(actual == expected).upper()}\n", encoding="utf-8")
    if actual != expected:
        raise EvidenceBlocked(f"Packages index SHA256 mismatch: {label}")
    return data


def extract_package(deb: Path, dest: Path, expected_name: str, expected_version: str, expected_arch: str,
                    evidence: Path, label: str) -> None:
    fields = {}
    for key in ("Package", "Version", "Architecture", "Depends"):
        fields[key] = run_checked(["dpkg-deb", "-f", str(deb), key], evidence / f"{label}-{key.lower()}.txt").strip()
    if (fields["Package"], fields["Version"], fields["Architecture"]) != (expected_name, expected_version, expected_arch):
        raise EvidenceBlocked(f"downloaded package identity mismatch: {label}")
    dest.mkdir(parents=True, exist_ok=True)
    run_checked(["dpkg-deb", "-x", str(deb), str(dest)], evidence / f"{label}-extract.txt")
    (evidence / f"{label}-metadata.txt").write_text(
        "\n".join(f"{k}={v}" for k, v in fields.items()) + "\n" +
        f"DEB_SHA256={sha256(deb.read_bytes()).hexdigest()}\n", encoding="utf-8")


def compare_debian_versions(left: str, right: str) -> int:
    for operator, result in (("lt", -1), ("gt", 1), ("eq", 0)):
        if subprocess.run(["dpkg", "--compare-versions", left, operator, right], check=False).returncode == 0:
            return result
    raise EvidenceBlocked("dpkg version comparison failed")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    journal = StageJournal(evidence / "stage-execution.json")
    for stage in STAGE_NAMES:
        journal.not_run(stage, "A preceding stage has not completed yet.")
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as stream:
            stream.write(f"evidence_dir={evidence}\n")
    work = Path(tempfile.mkdtemp(prefix="sa01-trust-bridge-"))
    statuses: dict[str, str] = {}
    error = ""
    diagnostic_roots = tuple(filter(None, (str(evidence.parent), os.getenv("RUNNER_TEMP", ""),
                                            os.getenv("GITHUB_WORKSPACE", ""), "/home/runner/")))
    try:
        # Debian trust is anchored to the independently pinned Trixie archive
        # and stable-release fingerprints, never to the Ubuntu runner keyring.
        keys_dir = work / "debian-keys"
        keys_dir.mkdir()
        journal.start("DEBIAN_METADATA_AUTHENTICATION", "debian-trixie-InRelease-signature.txt")
        archive_key = fetch(f"{DEBIAN_FTP_KEYS}/archive-key-13.asc", keys_dir / "archive-key-13.asc")
        stable_key = fetch(f"{DEBIAN_FTP_KEYS}/release-13.asc", keys_dir / "release-13.asc")
        if sha256_bytes(archive_key) != DEBIAN_ARCHIVE_KEY_SHA256:
            raise EvidenceBlocked("Debian Trixie archive key file differs from the separately published SHA256 pin")
        keyring = work / "debian-trixie.gpg"
        home = work / "gnupg-debian"
        home.mkdir(mode=0o700)
        env = os.environ.copy()
        env["GNUPGHOME"] = str(home)
        for source in (keys_dir / "archive-key-13.asc", keys_dir / "release-13.asc"):
            run_checked(["gpg", "--batch", "--no-tty", "--import", str(source)], evidence / f"debian-import-{source.stem}.txt", env=env)
        exported = subprocess.run(["gpg", "--batch", "--no-tty", "--export"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if exported.returncode or not exported.stdout:
            raise EvidenceBlocked("could not export pinned Debian public keys")
        keyring.write_bytes(exported.stdout)
        key_info = run_checked(["gpg", "--batch", "--no-tty", "--homedir", str(home), "--with-colons", "--fingerprint", "--list-keys"], evidence / "debian-key-identities.txt", env=env)
        debian_key_status = [pinned_signing_key_status(key_info, fpr)
                             for fpr in (DEBIAN_ARCHIVE_FPR, DEBIAN_STABLE_FPR)]
        (evidence / "debian-key-lifecycle.txt").write_text(
            "\n".join("\n".join(f"{key.upper()}={value}" for key, value in item.items())
                      for item in debian_key_status) + "\n", encoding="utf-8")
        (evidence / "trust-anchor-pins.txt").write_text(
            f"DEBIAN_ARCHIVE_FINGERPRINT={DEBIAN_ARCHIVE_FPR}\nDEBIAN_STABLE_FINGERPRINT={DEBIAN_STABLE_FPR}\n"
            f"DEBIAN_ARCHIVE_KEY_SHA256={DEBIAN_ARCHIVE_KEY_SHA256}\n"
            "FINGERPRINT_SOURCE=https://ftp-master.debian.org/keys.html\n"
            "ARCHIVE_KEY_SHA256_SOURCE=https://lists.debian.org/debian-devel-announce/2025/04/msg00001.html\n",
            encoding="utf-8")
        (evidence / "debian-root-acceptance-gap.txt").write_text(
            "DEBIAN_INDEPENDENT_TRUST_ANCHOR=NOT_ESTABLISHED\n"
            "CURRENT_TECHNICAL_BASIS=PINNED_DEBIAN_ARCHIVE_AND_STABLE_RELEASE_FINGERPRINTS; VALID_SIGNATURES; FINITE_METADATA_AGE_POLICY\n"
            "MISSING=INDEPENDENTLY_AUTHENTICATED_KEY_AUTHORITY_AND_LIFECYCLE_EVIDENCE\n"
            "MISSING=INDEPENDENT_AUTHENTICATION_OF_THE_INITIAL_FINGERPRINT_PINS\n"
            "REQUIRED_ACTION=OWNER_OR_INDEPENDENT_REVIEWER_VALIDATES_THE_PINNED_FINGERPRINTS_AND_KEY_LIFECYCLE_FROM_A_SEPARATELY_TRUSTED_CHANNEL\n"
            "NO_AUTOMATIC_TRUST_ACCEPTANCE=TRUE\n", encoding="utf-8")
        debian_url = f"{DEBIAN_BASE}/dists/trixie/InRelease"
        (evidence / "debian-freshness-policy.txt").write_text(
            f"VALID_UNTIL_REQUIRED=NO\nMAX_AGE_HOURS={DEBIAN_TRIXIE_MAX_AGE_HOURS}\n"
            "RATIONALE=Debian stable InRelease omits Valid-Until; use a finite local maximum age.\n",
            encoding="utf-8")
        _, debian_release = verify_release(debian_url, keyring, (DEBIAN_ARCHIVE_FPR, DEBIAN_STABLE_FPR), evidence,
                                           "debian-trixie", "stable", "trixie",
                                           DEBIAN_TRIXIE_MAX_AGE_HOURS)
        journal.finish("DEBIAN_METADATA_AUTHENTICATION", "PASS_WITH_PINNED_ROOT_LIMITATION",
                       objects_checked=1, evidence_id="debian-trixie-InRelease-signature.txt")
        journal.start("PACKAGE_INDEX_VERIFICATION", "debian-trixie-Packages-index.sha256")
        debian_index_path = "main/binary-amd64/Packages.xz"
        debian_index = authenticated_index(f"{DEBIAN_BASE}/dists/trixie", debian_release, debian_index_path, evidence, "debian-trixie")
        debian_entry = select_package(package_stanzas(debian_index), "ubuntu-keyring", UBUNTU_KEYRING_VERSION, "all")
        journal.finish("PACKAGE_INDEX_VERIFICATION", "PASS", objects_checked=1,
                       evidence_id="debian-trixie-Packages-index.sha256")
        journal.start("UBUNTU_KEYRING_AUTHENTICATION", "debian-ubuntu-keyring-package.sha256")
        deb = work / Path(debian_entry["Filename"]).name
        deb_data = fetch(f"{DEBIAN_BASE}/{debian_entry['Filename']}", deb)
        deb_hash = sha256_bytes(deb_data)
        (evidence / "debian-ubuntu-keyring-package.sha256").write_text(
            f"PACKAGE=ubuntu-keyring\nVERSION={UBUNTU_KEYRING_VERSION}\nARCH=all\nEXPECTED={debian_entry['SHA256'].lower()}\nACTUAL={deb_hash}\nMATCH={str(deb_hash == debian_entry['SHA256'].lower()).upper()}\n", encoding="utf-8")
        if deb_hash != debian_entry["SHA256"].lower():
            raise EvidenceBlocked("ubuntu-keyring .deb SHA256 differs from signed Debian Packages index")
        debian_dest = work / "debian-package"
        extract_package(deb, debian_dest, "ubuntu-keyring", UBUNTU_KEYRING_VERSION, "all", evidence, "debian-ubuntu-keyring")
        statuses["DEBIAN_PACKAGE_AUTHENTICITY"] = "PASS_WITH_PINNED_DEBIAN_FINGERPRINTS"
        statuses["DEBIAN_UBUNTU_KEYRING_ACQUIRED"] = "PASS"
        (evidence / "debian-key-source.sha256").write_text(
            f"archive-key-13.asc={sha256_bytes(archive_key)}\nrelease-13.asc={sha256_bytes(stable_key)}\n", encoding="utf-8")

        ubuntu_ring = debian_dest / "usr/share/keyrings/ubuntu-archive-keyring.gpg"
        if not ubuntu_ring.is_file():
            raise EvidenceBlocked("ubuntu-keyring package omitted expected archive keyring path")
        ubuntu_ring_hash = sha256(ubuntu_ring.read_bytes()).hexdigest()
        (evidence / "ubuntu-keyring-file.sha256").write_text(
            f"PATH=usr/share/keyrings/ubuntu-archive-keyring.gpg\nSHA256={ubuntu_ring_hash}\n", encoding="utf-8")
        (evidence / "ubuntu-official-identity-source.txt").write_text(
            f"EXPECTED_FINGERPRINT={UBUNTU_ARCHIVE_FPR}\nSOURCE=https://wiki.ubuntu.com/Security/FAQ\n"
            "SECONDARY_SOURCE=https://documentation.ubuntu.com/security/software-integrity/archive-verification/\n",
            encoding="utf-8")
        ubuntu_info = run_checked(["gpg", "--batch", "--no-tty", "--show-keys", "--with-colons", "--fingerprint", str(ubuntu_ring)], evidence / "ubuntu-keyring-identities.txt")
        lines = ubuntu_info.splitlines()
        target: dict[str, str] | None = None
        current_pub: dict[str, str] | None = None
        for line in lines:
            f = line.split(":")
            if f[0] == "pub":
                current_pub = {"validity": f[1], "bits": f[2], "algo": f[3], "created": f[5], "expires": f[6], "caps": f[11] if len(f) > 11 else ""}
            elif f[0] in {"sub", "sec"}:
                current_pub = None
            elif f[0] == "fpr" and current_pub is not None and f[9].upper() == UBUNTU_ARCHIVE_FPR:
                target = current_pub
                break
        if target is None:
            raise EvidenceBlocked("expected Ubuntu archive key fingerprint absent from Debian package")
        if target["validity"] in {"r", "e", "d"} or target["algo"] != "1" or int(target["bits"] or "0") < 3072 or "s" not in target["caps"]:
            raise EvidenceBlocked("Ubuntu archive key status, algorithm, size, or signing usage is unacceptable")
        if target["expires"] and int(target["expires"]) <= int(datetime.now(timezone.utc).timestamp()):
            raise EvidenceBlocked("Ubuntu archive key is expired")
        (evidence / "ubuntu-key-identity-summary.txt").write_text(
            f"FINGERPRINT={UBUNTU_ARCHIVE_FPR}\nALGORITHM=RSA\nBITS={target['bits']}\nCAPABILITIES={target['caps']}\nCREATED_EPOCH={target['created']}\nEXPIRES_EPOCH={target['expires'] or 'NO_EXPIRY'}\nREVOCATION_STATUS=NOT_REVOKED_IN_EXTRACTED_KEYRING\n", encoding="utf-8")
        statuses["UBUNTU_KEY_FINGERPRINT_MATCH"] = "PASS"
        statuses["UBUNTU_KEY_AUTHORITY"] = "MATCHED_TO_OFFICIAL_IDENTITY_VIA_DEBIAN_AUTHENTICATED_PACKAGE; ROOT_LIMITED_TO_PINNED_DEBIAN_FINGERPRINTS"
        journal.finish("UBUNTU_KEYRING_AUTHENTICATION", "PASS_WITH_DEBIAN_ROOT_LIMITATION",
                       objects_checked=1, evidence_id="ubuntu-key-identity-summary.txt")

        # Verify fresh Ubuntu metadata using only the independently obtained key.
        journal.start("UBUNTU_KEYRING_AUTHENTICATION", "ubuntu-ring-import.txt;ubuntu-pinned.gpg")
        isolated_home = work / "gnupg-ubuntu"
        isolated_home.mkdir(mode=0o700)
        ubuntu_env = os.environ.copy()
        ubuntu_env["GNUPGHOME"] = str(isolated_home)
        run_checked(["gpg", "--batch", "--no-tty", "--import", str(ubuntu_ring)], evidence / "ubuntu-ring-import.txt", env=ubuntu_env)
        exported_ubuntu = subprocess.run(["gpg", "--batch", "--no-tty", "--export", UBUNTU_ARCHIVE_FPR], env=ubuntu_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if exported_ubuntu.returncode or not exported_ubuntu.stdout:
            raise EvidenceBlocked("could not isolate the expected Ubuntu signer key")
        pinned_ubuntu_ring = work / "ubuntu-pinned.gpg"
        pinned_ubuntu_ring.write_bytes(exported_ubuntu.stdout)
        journal.finish("UBUNTU_KEYRING_AUTHENTICATION", "PASS_PINNED_KEY_EXPORTED; ROOT_LIMITED_TO_DEBIAN",
                       objects_checked=1, evidence_id="ubuntu-ring-import.txt;ubuntu-pinned.gpg")
        ubuntu_suites = ((UBUNTU_BASE, "noble"), (UBUNTU_BASE, "noble-updates"), (UBUNTU_SECURITY, "noble-security"))
        (evidence / "ubuntu-freshness-policy.txt").write_text(
            "IMMUTABLE_RELEASE=noble; Valid-Until absent; signed Release Date retained as provenance, not freshness proof\n"
            "MUTABLE_SUITES=noble-updates,noble-security; MAX_AGE_HOURS=720\n"
            "NOBLE_BASE_PACKAGE_VULNERABILITY_REVIEW=REQUIRES_CURRENT_FULL_SEMANTICS_OVAL_EVALUATION\n",
            encoding="utf-8")
        ubuntu_indexes: dict[str, list[dict[str, str]]] = {}
        for base, suite in ubuntu_suites:
            rel_url = f"{base}/dists/{suite}/InRelease"
            max_age = None if suite == "noble" else DEBIAN_TRIXIE_MAX_AGE_HOURS
            journal.start("UBUNTU_INRELEASE_AUTHENTICATION", f"ubuntu-{suite}-InRelease-signature.txt")
            _, release = verify_release(rel_url, pinned_ubuntu_ring, (UBUNTU_ARCHIVE_FPR,), evidence,
                                        f"ubuntu-{suite}", suite, "noble", max_age)
            journal.finish("UBUNTU_INRELEASE_AUTHENTICATION", "PASS_WITH_DEBIAN_BRIDGE_LIMITATION",
                           objects_checked=1, evidence_id=f"ubuntu-{suite}-InRelease-signature.txt")
            journal.start("PACKAGE_INDEX_VERIFICATION", f"ubuntu-{suite}-Packages-index.sha256")
            if "main/binary-amd64/Packages.xz" not in release_sha256_entries(release):
                raise EvidenceBlocked(f"Ubuntu {suite} Release identity/index path is not as expected")
            index_path = "main/binary-amd64/Packages.xz"
            index = authenticated_index(f"{base}/dists/{suite}", release, index_path, evidence, f"ubuntu-{suite}")
            ubuntu_indexes[suite] = package_stanzas(index)
            journal.finish("PACKAGE_INDEX_VERIFICATION", "PASS", objects_checked=len(ubuntu_indexes[suite]),
                           evidence_id=f"ubuntu-{suite}-Packages-index.sha256")
        statuses["UBUNTU_INRELEASE_INDEPENDENT_VERIFICATION"] = "PASS_WITH_DEBIAN_PACKAGE_AND_PINNED_DEBIAN_ROOT"

        journal.start("OPENSSL_PACKAGE_VERIFICATION", "ubuntu-openssl.sha256;ubuntu-libssl3t64.sha256")
        requested: dict[str, dict[str, str]] = {}
        for name in ("openssl", "libssl3t64"):
            entries = [p for suite in ("noble-security", "noble-updates", "noble") for p in ubuntu_indexes[suite]
                       if p.get("Package") == name and p.get("Architecture") == "amd64"]
            versions = sorted({p["Version"] for p in entries}, key=functools.cmp_to_key(compare_debian_versions))
            candidates = [v for v in versions if subprocess.run(["dpkg", "--compare-versions", v, "ge", OPENSSL_MIN_VERSION], check=False).returncode == 0]
            if not candidates:
                raise EvidenceBlocked(f"no signed {name} package at required version {OPENSSL_MIN_VERSION} or later")
            version = candidates[-1]
            records = [p for p in ubuntu_indexes["noble-security"]
                       if p.get("Package") == name and p.get("Version") == version and p.get("Architecture") == "amd64"]
            hashes = {p.get("SHA256", "").lower() for p in records}
            filenames = {p.get("Filename", "") for p in records}
            if len(hashes) != 1 or len(filenames) != 1 or not re.fullmatch(r"[0-9a-f]{64}", next(iter(hashes), "")):
                raise EvidenceBlocked(f"ambiguous signed package metadata for {name} {version}")
            requested[name] = records[0]
        if requested["openssl"]["Version"] != requested["libssl3t64"]["Version"]:
            raise EvidenceBlocked("OpenSSL and libssl package versions do not match")
        requested_debs: dict[str, Path] = {}
        for name, entry in requested.items():
            deb = work / Path(entry["Filename"]).name
            data = fetch(f"{UBUNTU_SECURITY}/{entry['Filename']}", deb)
            actual = sha256_bytes(data)
            if actual != entry["SHA256"].lower():
                raise EvidenceBlocked(f"Ubuntu {name} package SHA256 mismatch")
            (evidence / f"ubuntu-{name}.sha256").write_text(
                f"PACKAGE={name}\nVERSION={entry['Version']}\nARCH={entry['Architecture']}\nEXPECTED={entry['SHA256']}\nACTUAL={actual}\nMATCH=TRUE\nSOURCE=ubuntu-noble-security-signed-Packages-index\n", encoding="utf-8")
            # Direct packages are authenticated here; all packages are extracted
            # together only after the complete package-level dependency graph is
            # selected from authenticated Ubuntu indexes.
            requested_debs[name] = deb
        journal.finish("OPENSSL_PACKAGE_VERIFICATION", "PASS", objects_checked=len(requested_debs),
                       evidence_id="ubuntu-openssl.sha256;ubuntu-libssl3t64.sha256")

        journal.start("RUNTIME_DEPENDENCY_RESOLUTION", "runtime-package-graph.txt")
        closure = select_dependency_graph(roots=list(requested.values()), indexes=ubuntu_indexes,
                                          compare=compare_debian_versions)
        suite_base = {"noble-security": UBUNTU_SECURITY, "noble-updates": UBUNTU_BASE,
                      "noble": UBUNTU_BASE}
        runtime_root = work / "runtime-root"
        runtime_root.mkdir()
        file_owners: dict[str, tuple[str, str, str]] = {}
        runtime_inventory: list[dict[str, str]] = []
        symlink_inventory: list[dict[str, str]] = []
        dependency_rows: list[str] = []
        for name, entry, suite in closure:
            deb = requested_debs.get(name)
            if deb is None:
                deb = work / (name + ".deb")
                data = fetch(f"{suite_base[suite]}/{entry['Filename']}", deb)
                actual = sha256_bytes(data)
                if actual != entry["SHA256"].lower():
                    raise EvidenceBlocked("runtime package SHA256 mismatch: " + name)
            elif sha256_bytes(deb.read_bytes()) != entry["SHA256"].lower():
                raise EvidenceBlocked("direct runtime package SHA256 mismatch: " + name)
            (evidence / f"runtime-package-{name}.sha256").write_text(
                f"PACKAGE={name}\nVERSION={entry['Version']}\nARCH={entry['Architecture']}\nSUITE={suite}\n"
                f"EXPECTED={entry['SHA256'].lower()}\nACTUAL={sha256_bytes(deb.read_bytes())}\nMATCH=TRUE\n",
                encoding="utf-8")
            extract_package(deb, runtime_root, name, entry["Version"], entry["Architecture"],
                            evidence, f"runtime-package-{name}")
            for path in runtime_root.rglob("*"):
                rel = path.relative_to(runtime_root).as_posix()
                if path.is_symlink():
                    digest = "SYMLINK:" + os.readlink(path)
                    old = file_owners.get(rel)
                    if old and old[2] != digest:
                        raise EvidenceBlocked("runtime package symlink collision: " + rel)
                    if not old:
                        file_owners[rel] = (name, entry["Version"], digest)
                    continue
                if not path.is_file():
                    continue
                digest = sha256(path.read_bytes()).hexdigest()
                old = file_owners.get(rel)
                if old and old[2] != digest:
                    raise EvidenceBlocked("runtime package file collision with different content: " + rel)
                if not old:
                    file_owners[rel] = (name, entry["Version"], digest)
            dependency_rows.append(f"PACKAGE={name}\nVERSION={entry['Version']}\nARCH={entry['Architecture']}\nSUITE={suite}\n"
                                   f"SOURCE_PACKAGE={entry.get('Source', name)}\nDEPENDENCY_PARENT={entry.get('_Dependency-Parents', 'UNKNOWN')}\n"
                                   f"DEPENDS={entry.get('Depends', '')}\n"
                                   f"PRE_DEPENDS={entry.get('Pre-Depends', '')}\nSHA256={entry['SHA256'].lower()}\n")
        expected_interpreter = "/lib64/ld-linux-x86-64.so.2"
        layout_alias = runtime_root / "lib64"
        layout_package_count = 0
        if os.path.lexists(layout_alias):
            if not layout_alias.is_symlink() or os.readlink(layout_alias) != "usr/lib64":
                raise RuntimeBlocked("existing authenticated /lib64 layout does not match the expected Ubuntu ABI alias")
            layout_record = file_owners.get("lib64")
            if not layout_record or layout_record[2] != "SYMLINK:usr/lib64":
                raise RuntimeBlocked("existing /lib64 layout lacks authenticated package provenance")
        else:
            layout_records = [(suite, record) for suite, records in ubuntu_indexes.items() for record in records
                              if record.get("Package") == "base-files" and record.get("Architecture") == "amd64"]
            if not layout_records:
                raise RuntimeBlocked("authenticated base-files package index record is absent")
            layout_versions = sorted({record.get("Version", "") for _, record in layout_records},
                                     key=functools.cmp_to_key(compare_debian_versions))
            layout_version = layout_versions[-1]
            exact_layout_records = [(suite, record) for suite, record in layout_records
                                    if record.get("Version") == layout_version]
            layout_identities = {(record.get("SHA256", "").lower(), record.get("Filename", ""))
                                 for _, record in exact_layout_records}
            if len(layout_identities) != 1:
                raise RuntimeBlocked("authenticated base-files package record is ambiguous")
            layout_suite, layout_entry = max(exact_layout_records,
                                             key=lambda pair: {"noble-security": 3, "noble-updates": 2,
                                                               "noble": 1}.get(pair[0], 0))
            if not re.fullmatch(r"[0-9a-f]{64}", layout_entry.get("SHA256", "")) or not layout_entry.get("Filename"):
                raise RuntimeBlocked("authenticated base-files package record lacks exact SHA256 or Filename")
            layout_deb = work / "base-files-layout.deb"
            layout_data = fetch(f"{suite_base[layout_suite]}/{layout_entry['Filename']}", layout_deb)
            layout_actual = sha256_bytes(layout_data)
            if layout_actual != layout_entry["SHA256"].lower():
                raise RuntimeBlocked("base-files layout package SHA256 mismatch")
            layout_source_root = work / "base-files-layout-source"
            extract_package(layout_deb, layout_source_root, "base-files", layout_version, "amd64",
                            evidence, "runtime-layout-base-files")
            link_target = materialize_authenticated_directory_symlink(
                source=layout_source_root / "lib64", source_root=layout_source_root,
                destination=layout_alias, root=runtime_root, expected_target="usr/lib64")
            file_owners["lib64"] = ("base-files", layout_version, "SYMLINK:" + link_target)
            layout_package_count = 1
            (evidence / "runtime-layout-package-base-files.txt").write_text(
                f"PACKAGE=base-files\nVERSION={layout_version}\nARCH=amd64\nSUITE={layout_suite}\n"
                f"SOURCE_PACKAGE={layout_entry.get('Source', 'base-files')}\n"
                f"EXPECTED_SHA256={layout_entry['SHA256'].lower()}\nACTUAL_SHA256={layout_actual}\nMATCH=TRUE\n"
                "ROLE=AUTHENTICATED_PT_INTERP_FILESYSTEM_LAYOUT\n"
                "PACKAGE_MAINTAINER_SCRIPTS=NOT_RUN\nSYSTEM_INSTALL=NOT_PERFORMED\n"
                f"SYMLINK_PATH=/lib64\nSYMLINK_TARGET={link_target}\n"
                "TARGET_PATH=/usr/lib64/ld-linux-x86-64.so.2\n",
                encoding="utf-8")
        for rel, (owner, version, digest) in sorted(file_owners.items()):
            row = {"path": rel, "package": owner, "version": version, "sha256": digest}
            if digest.startswith("SYMLINK:"):
                symlink_inventory.append(row)
            else:
                runtime_inventory.append(row)
        (evidence / "runtime-package-graph.txt").write_text("\n".join(dependency_rows), encoding="utf-8")
        (evidence / "runtime-file-inventory.txt").write_text(
            "\n".join("\t".join(row[k] for k in ("path", "package", "version", "sha256"))
                      for row in runtime_inventory) + "\n", encoding="utf-8")
        (evidence / "runtime-symlink-inventory.txt").write_text(
            "\n".join("\t".join(row[k] for k in ("path", "package", "version", "sha256"))
                      for row in symlink_inventory) + ("\n" if symlink_inventory else "NONE_FOUND\n"),
            encoding="utf-8")
        journal.finish("RUNTIME_DEPENDENCY_RESOLUTION", "PASS_WITH_AUTHENTICATED_INDEXES",
                       objects_checked=len(closure) + layout_package_count,
                       evidence_id="runtime-package-graph.txt" +
                       (";runtime-layout-package-base-files.txt" if layout_package_count else ""))
        runtime_files = [RuntimeFile(runtime_root / row["path"], row["package"], row["version"],
                                     row["sha256"], True) for row in runtime_inventory]
        openssl_path = runtime_root / "usr/bin/openssl"
        journal.start("PROVIDER_MODULE_INVENTORY", "openssl-provider-inventory.txt")
        provider_files = [row for row in runtime_inventory if "/ossl-modules/" in "/" + row["path"]]
        (evidence / "openssl-provider-inventory.txt").write_text(
            "\n".join(f"{row['path']}\t{row['package']}\t{row['version']}\t{row['sha256']}" for row in provider_files)
            + ("\n" if provider_files else "NONE_FOUND\n"), encoding="utf-8")
        if provider_files:
            journal.finish("PROVIDER_MODULE_INVENTORY", "PASS_PACKAGE_AUTHENTICATED; STATIC_ELF_CHECK_PENDING",
                           objects_checked=len(provider_files), evidence_id="openssl-provider-inventory.txt")
        else:
            journal.finish("PROVIDER_MODULE_INVENTORY", "BLOCKED_PROVIDER_INVENTORY_EMPTY",
                           evidence_id="openssl-provider-inventory.txt", error_category="MissingProvider")
        journal.start("ELF_STATIC_ANALYSIS", "runtime-elf-graph.txt")
        executable_info = inspect_elf(openssl_path)
        if executable_info.interpreter != expected_interpreter:
            raise RuntimeBlocked("unexpected OpenSSL PT_INTERP")
        graph = resolve_static_graph(root=runtime_root, executable=openssl_path,
                                     interpreter=expected_interpreter,
                                     library_dirs=("/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"),
                                     files=runtime_files,
                                     additional_roots=[runtime_root / row["path"] for row in provider_files])
        (evidence / "runtime-elf-graph.txt").write_text(
            "\n".join("\t".join(row[k] for k in ("path", "package", "version", "sha256", "elf_class", "machine", "interpreter", "needed"))
                      for row in graph) + "\n", encoding="utf-8")
        journal.finish("ELF_STATIC_ANALYSIS", "PASS_STATIC_METADATA_ONLY; PROVIDER_MODULES_INCLUDED",
                       objects_checked=len(graph),
                       evidence_id="runtime-elf-graph.txt")
        (evidence / "openssl-runtime-policy.txt").write_text(
            "CANDIDATE_EXECUTION=NOT_RUN; VERIFIER_GATE_REQUIRED\n"
            "LD_PRELOAD=UNSET\nLD_AUDIT=UNSET\nOPENSSL_ENGINES=UNSET\n"
            "LD_LIBRARY_PATH=STAGED_/lib/x86_64-linux-gnu:STAGED_/usr/lib/x86_64-linux-gnu\n"
            "ELF_RPATH_RUNPATH=REJECTED\n"
            f"EXPECTED_PT_INTERP={expected_interpreter}\n"
            "OPENSSL_CONF=NOT_ACCEPTED_UNTIL_CONFIGURATION_BINDING_PASS\n"
            "OPENSSL_MODULES=NOT_ACCEPTED_UNTIL_PROVIDER_BINDING_PASS\n"
            "ACTUAL_RUNTIME_BINDING=NOT_RUN\n", encoding="utf-8")
        statuses["RUNTIME_PACKAGE_COUNT"] = str(len(closure))
        statuses["PACKAGE_FILE_COUNT"] = str(len(runtime_inventory) + len(symlink_inventory))
        statuses["RUNTIME_FILE_COUNT"] = str(len(graph))
        statuses["RUNTIME_DEPENDENCY_GRAPH"] = "AVAILABLE"
        statuses["RUNTIME_PACKAGE_AUTHENTICITY"] = "PASS_WITH_PINNED_UBUNTU_ARCHIVE_CHAIN"
        statuses["ELF_RESOLUTION"] = "PASS_STATIC_METADATA_ONLY"
        statuses["PROVIDER_AUTHENTICITY"] = provider_inventory_status(len(provider_files))
        statuses["PATCHED_PACKAGES_HASH_VERIFICATION"] = "PASS"
        statuses["PATCHED_OPENSSL_VERSION"] = requested["openssl"]["Version"]
        statuses["PATCHED_LIBSSL_VERSION"] = requested["libssl3t64"]["Version"]
        (evidence / "patched-package-versions.txt").write_text(
            f"OPENSSL={requested['openssl']['Version']}\nLIBSSL3T64={requested['libssl3t64']['Version']}\nMINIMUM={OPENSSL_MIN_VERSION}\n",
            encoding="utf-8")
        journal.start("CONFIGURATION_VERIFICATION", "openssl-configuration-blocker.txt")
        statuses["CONFIGURATION_BINDING"] = "BLOCKED_PENDING_AUTHENTICATED_CONFIG_AND_CONTROLLED_RUNTIME_BINDING"
        statuses["OPENSSL_RUNTIME_CLOSURE"] = "BLOCKED_PENDING_ACTUAL_CONTROLLED_RUNTIME_BINDING"
        config_candidates = [runtime_root / "etc/ssl/openssl.cnf", runtime_root / "usr/lib/ssl/openssl.cnf"]
        config_path = next((p for p in config_candidates if p.exists() or p.is_symlink()), None)
        if config_path is None:
            statuses["CONFIGURATION_BINDING"] = "BLOCKED_CONFIGURATION_ABSENT"
            (evidence / "openssl-configuration-verification.txt").write_text(
                "STATUS=BLOCKED_CONFIGURATION_ABSENT\nRUNTIME_BINDING=NOT_RUN\n", encoding="utf-8")
            journal.finish("CONFIGURATION_VERIFICATION", "BLOCKED_CONFIGURATION_ABSENT",
                           evidence_id="openssl-configuration-verification.txt", error_category="MissingConfiguration")
        else:
            try:
                config_resolved = config_path.resolve(strict=True)
                config_rel = config_resolved.relative_to(runtime_root).as_posix()
                config_owner = file_owners.get(config_rel)
                verify_configuration(config_path, runtime_root,
                                     config_owner[2] if config_owner else "",
                                     bool(config_owner and not config_owner[2].startswith("SYMLINK:")))
                statuses["CONFIGURATION_BINDING"] = "PASS_STATIC_PACKAGE_AUTHENTICATED; CONTROLLED_RUNTIME_BINDING_NOT_RUN"
                config_hash = sha256(config_resolved.read_bytes()).hexdigest()
                (evidence / "openssl-configuration-verification.txt").write_text(
                    f"STATUS=PASS_STATIC_PACKAGE_AUTHENTICATED\nPATH={config_rel}\nSHA256={config_hash}\n"
                    "INCLUDE_AND_DYNAMIC_COMPONENT_SCAN=PASS\nCONTROLLED_RUNTIME_BINDING=NOT_RUN\n",
                    encoding="utf-8")
                journal.finish("CONFIGURATION_VERIFICATION", "PASS_STATIC_ONLY; RUNTIME_BINDING_NOT_RUN",
                               objects_checked=1, evidence_id="openssl-configuration-verification.txt")
            except Exception as exc:
                statuses["CONFIGURATION_BINDING"] = "BLOCKED_" + type(exc).__name__.upper()
                (evidence / "openssl-configuration-blocker.txt").write_text(
                    f"BLOCKER_TYPE={type(exc).__name__}\n", encoding="utf-8")
                (evidence / "openssl-configuration-verification.txt").write_text(
                    f"STATUS=BLOCKED\nERROR_CATEGORY={type(exc).__name__}\nRUNTIME_BINDING=NOT_RUN\n", encoding="utf-8")
                journal.finish("CONFIGURATION_VERIFICATION", "BLOCKED", evidence_id="openssl-configuration-verification.txt",
                               error_category=type(exc).__name__,
                               diagnostic=f"{type(exc).__name__}: {exc or 'exception message is empty'}",
                               traceback_text=traceback.format_exc(),
                               diagnostic_roots=diagnostic_roots)

        journal.start("BOUNDED_KMS_PROFILE", "openssl-kms-bounded-profile.txt")
        profile_path = Path(__file__).resolve().parents[1] / "profiles" / "openssl-kms-minimal.cnf"
        try:
            profile_evidence = bounded_kms_profile_evidence(profile_path, runtime_graph=graph,
                                                            provider_rows=provider_files)
            (evidence / "openssl-kms-bounded-profile.txt").write_text(profile_evidence, encoding="utf-8")
            profile_digest = next(line.partition("=")[2] for line in profile_evidence.splitlines()
                                  if line.startswith("PROFILE_SHA256="))
            statuses["KMS_PROFILE_STATUS"] = "CONDITIONAL_STATIC_CANDIDATE_VALID; PRIMARY_KMS_EVIDENCE_REQUIRED"
            statuses["KMS_PROFILE_SHA256"] = profile_digest
            journal.finish("BOUNDED_KMS_PROFILE", "CONDITIONAL_STATIC_CANDIDATE_VALID; EXECUTION_NOT_RUN",
                           objects_checked=1, evidence_id="openssl-kms-bounded-profile.txt",
                           error_category="KMSPrimaryEvidenceMissing")
        except Exception as exc:
            statuses["KMS_PROFILE_STATUS"] = "BLOCKED"
            statuses["KMS_PROFILE_SHA256"] = "NOT_ESTABLISHED"
            journal.finish("BOUNDED_KMS_PROFILE", "BLOCKED", evidence_id="openssl-kms-bounded-profile.txt",
                           error_category=type(exc).__name__, diagnostic=f"{type(exc).__name__}: {exc}",
                           diagnostic_roots=diagnostic_roots)

        # Collect and validate each official OVAL feed independently so a failure
        # in one dataset cannot hide the other dataset's actual disposition.
        import bz2
        feed_urls = {
            "cve": "https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2",
            "usn": "https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2",
        }
        oval_records: dict[str, DatasetRecord] = {}
        oval_metadata = {}
        oval_document_errors: dict[str, str] = {}
        journal.start("OVAL_DOCUMENT_VALIDATION", "ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt")
        for name, url in feed_urls.items():
            record_path = evidence / f"ubuntu-noble-{name}-oval.txt"
            try:
                raw = fetch(url, work / f"noble-{name}.oval.xml.bz2")
                xml_data = bz2.decompress(raw)
                metadata = oval_document_metadata(xml_data)
                retrieved = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                record = DatasetRecord(url, retrieved, metadata.generator_timestamp, sha256_bytes(raw),
                                       "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE", metadata.schema_versions)
                oval_records[name] = record
                oval_metadata[name] = metadata
                (record_path).write_text(
                    f"SOURCE_URL={url}\nRETRIEVED_UTC={retrieved}\n"
                    f"GENERATOR_TIMESTAMP={metadata.generator_timestamp}\n"
                    f"GENERATOR_TIMESTAMP_TYPE={metadata.timestamp_type}\n"
                    f"OVAL_SCHEMA_VERSIONS={','.join(metadata.schema_versions)}\n"
                    "OVAL_SCHEMA_TIMESTAMP_TYPE_SOURCE=https://github.com/OVALProject/Language/blob/master/schemas/oval-common-schema.xsd\n"
                    "W3C_DATETIME_SEMANTICS_SOURCE=https://www.w3.org/TR/xmlschema-2/\n"
                    "TIMESTAMP_MEANING=XML_DOCUMENT_COMPILE_TIME\n"
                    "INDEPENDENT_AUTHENTICATED_PUBLICATION_TIME=NOT_AVAILABLE_IN_THIS_PIPELINE\n"
                    "HTTP_LAST_MODIFIED=NOT_USED_AS_GENERATION_TIME\n"
                    f"COMPRESSED_DATASET_SHA256={record.sha256}\n"
                    "XML_SCHEMA_VALIDATION=NOT_RUN\n"
                    "AUTHENTICATION=HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE\n",
                    encoding="utf-8")
            except Exception as exc:
                oval_document_errors[name] = sanitize_diagnostic(
                    f"{type(exc).__name__}: {exc or 'exception message is empty'}", diagnostic_roots)
                record_path.write_text(
                    f"SOURCE_URL={url}\nDOCUMENT_STATUS=BLOCKED\n"
                    f"ERROR_CATEGORY={type(exc).__name__}\n"
                    f"DIAGNOSTIC={oval_document_errors[name]}\n", encoding="utf-8")
        if oval_document_errors:
            doc_diag = "; ".join(f"{name}:{reason}" for name, reason in sorted(oval_document_errors.items()))
            journal.finish("OVAL_DOCUMENT_VALIDATION", "BLOCKED_DOCUMENT_OR_METADATA_INVALID",
                           objects_checked=len(oval_records), evidence_id="ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt",
                           error_category="OVALFeedDocumentError", diagnostic=doc_diag,
                           diagnostic_roots=diagnostic_roots)
        else:
            journal.finish("OVAL_DOCUMENT_VALIDATION", "PASS_METADATA_ONLY; XSD_VALIDATION_NOT_RUN",
                           objects_checked=len(oval_records), evidence_id="ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt")

        journal.start("OVAL_FRESHNESS", "ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt")
        freshness_errors: dict[str, str] = {}
        freshness_results: dict[str, str] = {}
        for name, record in oval_records.items():
            try:
                freshness_results[name] = dataset_status(record, now=datetime.now(timezone.utc),
                                                         max_age=timedelta(hours=24))
            except AdvisoryBlocked as exc:
                freshness_errors[name] = str(exc)
            metadata = oval_metadata[name]
            try:
                earliest, latest = timestamp_utc_interval(metadata.generator_timestamp)
                interval = f"[{earliest.isoformat()},{latest.isoformat()}]"
            except AdvisoryBlocked:
                interval = "UNAVAILABLE"
            statuses[f"OVAL_{name.upper()}_SCHEMA_VERSIONS"] = ",".join(metadata.schema_versions)
            statuses[f"OVAL_{name.upper()}_GENERATOR_TIMESTAMP_TYPE"] = metadata.timestamp_type
            statuses[f"OVAL_{name.upper()}_GENERATION_UTC_INTERVAL"] = interval
            statuses[f"OVAL_{name.upper()}_FRESHNESS"] = freshness_results.get(name, "BLOCKED")
            path = evidence / f"ubuntu-noble-{name}-oval.txt"
            with path.open("a", encoding="utf-8") as stream:
                stream.write(f"GENERATION_UTC_INTERVAL={interval}\n")
                stream.write(f"FRESHNESS={freshness_results.get(name, 'BLOCKED')}\n")
                if name in freshness_errors:
                    stream.write(f"FRESHNESS_BLOCKER={freshness_errors[name]}\n")
        missing_feeds = sorted(set(feed_urls) - set(oval_records))
        for name in missing_feeds:
            statuses[f"OVAL_{name.upper()}_FRESHNESS"] = "BLOCKED_DOCUMENT_NOT_AVAILABLE"
        if freshness_errors or missing_feeds or len(oval_records) != len(feed_urls):
            freshness_diag = "; ".join(
                [f"{name}:{reason}" for name, reason in sorted(freshness_errors.items())]
                + [f"{name}:document unavailable" for name in missing_feeds]
            ) or "one or more required OVAL feeds were not validated"
            journal.finish("OVAL_FRESHNESS", "BLOCKED_FRESHNESS_OR_FEED_INCOMPLETE",
                           objects_checked=len(oval_records), evidence_id="ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt",
                           error_category="FreshnessOrRequiredFeedBlocked", diagnostic=freshness_diag)
        else:
            journal.finish("OVAL_FRESHNESS", "PASS_WITH_HTTPS_SOURCE_LIMITATION",
                           objects_checked=len(oval_records), evidence_id="ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt")

        (evidence / "advisory-source-assessment.txt").write_text(
            "CANONICAL_OSV_REFERENCE=https://documentation.ubuntu.com/security/security-updates/osv/\n"
            "CANONICAL_OPENVEX_REFERENCE=https://documentation.ubuntu.com/security/security-features/vex-sbom/\n"
            "CANONICAL_OVAL_REFERENCE=https://documentation.ubuntu.com/security/security-updates/oval/\n"
            "CANONICAL_OSV=SUPPLEMENTARY_CANDIDATE; package/source/binary and exact Debian-version mapping required\n"
            "CANONICAL_OSV_MAPPING=Ubuntu source package and release plus exact ecosystem_specific binary/version; compare Debian versions\n"
            "CANONICAL_OSV_NOT_AFFECTED_OR_DNE=OMITTED_FROM_AFFECTED; ABSENCE_IS_NOT_A_COMPLETE_INVENTORY_PROOF\n"
            "CANONICAL_OSV_NEEDS_TRIAGE_NEEDED_IGNORED_PENDING_DEFERRED_IN_PROGRESS=NO_FIXED_VERSION; BLOCKING_OR_UNRESOLVED\n"
            "CANONICAL_OSV_RELEASED=FIXED_RANGE_RECORDED; EXACT_PACKAGE_VERSION_EVALUATION_REQUIRED\n"
            "CANONICAL_OSV_ABSENCE_OF_AFFECTED_ENTRY=NOT_PROOF_OF_SAFETY\n"
            "CANONICAL_OPENVEX=SUPPLEMENTARY_CANDIDATE; exact Ubuntu PURL and one unambiguous status required\n"
            "CANONICAL_OPENVEX_PACKAGE_ID=EXACT_PKG_DEB_UBUNTU_NAME_VERSION_ARCH_DISTRO; NO_ABBREVIATED_VERSION_MATCH\n"
            "CANONICAL_VEX_AFFECTED_OR_UNDER_INVESTIGATION=BLOCKING\n"
            "CANONICAL_VEX_FIXED_OR_NOT_AFFECTED=SUPPLEMENTARY_DISPOSITION_ONLY\n"
            "OSV_VEX_DATASET_PROVENANCE_AND_FRESHNESS=NOT_ACCEPTED_BY_THIS_RUN\n"
            "MANDATORY_OVAL_GATE=RETAINED; NO_SOURCE_SUBSTITUTION\n"
            "FULL_SEMANTICS_SCAP_EVALUATOR=NOT_CONFIGURED_OR_INDEPENDENTLY_ACCEPTED\n",
            encoding="utf-8")
        journal.not_run("OVAL_APPLICABILITY_EVALUATION",
                        "No independently accepted full-semantics SCAP/OVAL evaluator is configured.")
        journal.start("ADVISORY_CLEARANCE", "advisory-source-assessment.txt;ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt")
        journal.finish("ADVISORY_CLEARANCE", "BLOCKED_PENDING_FRESH_OVAL_AND_ACCEPTED_FULL_SEMANTICS_EVALUATOR",
                       objects_checked=len(oval_records),
                       evidence_id="advisory-source-assessment.txt;ubuntu-noble-cve-oval.txt;ubuntu-noble-usn-oval.txt",
                       error_category="EvaluatorNotAcceptedOrOVALFreshnessNotEstablished")
        journal.set_result("INDEPENDENT_TRUST_ANCHOR", "NOT_ESTABLISHED",
                           evidence_id="trust-anchor-pins.txt", error_category="IndependentRootEvidenceMissing")
        (evidence / "independent-trust-root-limitation.txt").write_text(
            "INITIAL_DEBIAN_FINGERPRINT_AUTHORITY=NOT_ESTABLISHED\n"
            "PUBLIC_HTTPS_PAGES_AND_FINGERPRINT_MATCHES=CORROBORATION_ONLY_NOT_INDEPENDENT_ROOT_PROOF\n"
            "REQUIRED=AUTHENTICATED_OUT_OF_BAND_OWNER_OR_INDEPENDENT_REVIEWER_BINDING_TO_THE_INITIAL_ARCHIVE_ROOT\n"
            "STATUS=BLOCKED\n", encoding="utf-8")
        statuses["CVE_OVAL_EVALUATION"] = "BLOCKED_PENDING_ACCEPTED_FULL_SEMANTICS_SCAP_EVALUATOR"
        statuses["USN_OVAL_EVALUATION"] = "BLOCKED_PENDING_ACCEPTED_FULL_SEMANTICS_SCAP_EVALUATOR"
        statuses["UNRESOLVED_APPLICABLE_ADVISORIES"] = "UNKNOWN"
        statuses["OPENSSL_ADVISORY_CLEARANCE"] = "BLOCKED"
        statuses["INDEPENDENT_TRUST_ANCHOR"] = "NOT_ESTABLISHED"
        package_authentication = "PASS" if (
            statuses.get("PATCHED_PACKAGES_HASH_VERIFICATION") == "PASS"
            and statuses.get("RUNTIME_PACKAGE_AUTHENTICITY", "").startswith("PASS")
            and statuses.get("PROVIDER_AUTHENTICITY", "").startswith("PASS")
        ) else "BLOCKED"
        runtime_closure = "PASS" if (
            statuses.get("OPENSSL_RUNTIME_CLOSURE") == "PASS"
            and statuses.get("CONFIGURATION_BINDING", "").startswith("PASS")
        ) else "BLOCKED"
        journal.start("FINAL_VERIFIER_GATE", "trust-gate-status.txt")
        statuses["OPENSSL_VERIFIER_TRUST"] = verifier_gate(
            package_authenticity=package_authentication,
            runtime_closure=runtime_closure,
            advisory_clearance=statuses.get("OPENSSL_ADVISORY_CLEARANCE", "BLOCKED"),
            independent_trust_anchor=statuses.get("INDEPENDENT_TRUST_ANCHOR", "NOT_ESTABLISHED"))
        journal.finish("FINAL_VERIFIER_GATE", statuses["OPENSSL_VERIFIER_TRUST"], objects_checked=4,
                       evidence_id="trust-gate-status.txt",
                       error_category=None if statuses["OPENSSL_VERIFIER_TRUST"] == "PASS" else "MandatoryTrustGateNotPassed")
        statuses.setdefault("OPENSSL_RUNTIME_CLOSURE", "NOT_ESTABLISHED")
        statuses.setdefault("OPENSSL_ADVISORY_CLEARANCE", "NOT_ESTABLISHED")
        statuses.setdefault("OPENSSL_VERIFIER_TRUST", "BLOCKED")
    except Exception as exc:  # Evidence is still uploaded with an explicit blocker.
        error = sanitize_diagnostic(f"{type(exc).__name__}: {exc or 'exception message is empty'}", diagnostic_roots)
        journal.fail_current(exc, traceback.format_exc(), diagnostic_roots)
        safe_trace = sanitize_diagnostic(traceback.format_exc(), diagnostic_roots)
        (evidence / "bridge-diagnostic.txt").write_text(f"BLOCKER={error}\n{safe_trace}\n", encoding="utf-8")
        print(f"BRIDGE_FAILURE={error}", file=sys.stderr, flush=True)
        statuses.setdefault("DEBIAN_TRUST_ANCHOR", "NOT_ESTABLISHED")
        statuses.setdefault("DEBIAN_PACKAGE_AUTHENTICITY", "NOT_ESTABLISHED")
        statuses.setdefault("DEBIAN_UBUNTU_KEYRING_ACQUIRED", "NOT_ESTABLISHED")
        statuses.setdefault("UBUNTU_KEY_FINGERPRINT_MATCH", "NOT_ESTABLISHED")
        statuses.setdefault("UBUNTU_KEY_AUTHORITY", "NOT_ESTABLISHED")
        statuses.setdefault("UBUNTU_INRELEASE_INDEPENDENT_VERIFICATION", "NOT_RUN")
        statuses.setdefault("PATCHED_PACKAGES_HASH_VERIFICATION", "NOT_RUN")
        statuses.setdefault("OPENSSL_RUNTIME_CLOSURE", "NOT_ESTABLISHED")
        statuses.setdefault("OPENSSL_ADVISORY_CLEARANCE", "NOT_ESTABLISHED")
        statuses["OPENSSL_VERIFIER_TRUST"] = "BLOCKED"
    finally:
        statuses.setdefault("DEBIAN_TRUST_ANCHOR", "PINNED_OFFICIAL_DEBIAN_TRIXIE_FINGERPRINTS; INDEPENDENT ACCEPTANCE LIMITED")
        statuses["KMS_MATHEMATICAL_VERIFICATION"] = "NOT_RUN"
        statuses["KMS_KEY_AUTHORITY"] = "NOT_ASSESSED"
        statuses["TUF_TRUST_ANCHOR"] = "NOT_ESTABLISHED"
        statuses["COSIGN_EXECUTION"] = "NOT_RUN"
        if journal.records["OVAL_APPLICABILITY_EVALUATION"]["status"] == "NOT_RUN":
            journal.not_run("OVAL_APPLICABILITY_EVALUATION", "Not evaluated; no accepted full-semantics evaluator.")
        if journal.records["ADVISORY_CLEARANCE"]["status"] == "NOT_RUN":
            journal.not_run("ADVISORY_CLEARANCE", "OVAL inputs or evaluator prerequisite failed before advisory clearance could be assessed.")
        if journal.records["INDEPENDENT_TRUST_ANCHOR"]["status"] == "NOT_RUN":
            journal.set_result("INDEPENDENT_TRUST_ANCHOR", "NOT_ESTABLISHED",
                               evidence_id="trust-anchor-pins.txt", error_category="IndependentRootEvidenceMissing")
        if journal.records["FINAL_VERIFIER_GATE"]["status"] == "NOT_RUN":
            journal.set_result("FINAL_VERIFIER_GATE", "BLOCKED", evidence_id="trust-gate-status.txt",
                               error_category="PrerequisiteEvaluationFailed")
        journal.write()
        (evidence / "trust-gate-status.txt").write_text(
            "\n".join(f"{key}={value}" for key, value in sorted(statuses.items())) +
            (f"\nBLOCKER={error}" if error else "") + "\n", encoding="utf-8")
        runner_keyring = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
        if runner_keyring.is_file():
            runner_keys = run_checked(["gpg", "--batch", "--no-tty", "--show-keys", "--with-colons", "--fingerprint", str(runner_keyring)], evidence / "runner-ubuntu-keyring-identities.txt")
            runner_match = UBUNTU_ARCHIVE_FPR in runner_keys
            (evidence / "runner-keyring-comparison.txt").write_text(
                f"RUNNER_KEYRING_SHA256={sha256(runner_keyring.read_bytes()).hexdigest()}\n"
                f"EXPECTED_FINGERPRINT_PRESENT={str(runner_match).upper()}\n"
                "AUTHORITY_USE=COMPARISON_ONLY_NOT_TRUST_ANCHOR\n", encoding="utf-8")
        else:
            (evidence / "runner-keyring-comparison.txt").write_text("RUNNER_KEYRING=UNAVAILABLE\nAUTHORITY_USE=NOT_USED\n", encoding="utf-8")
        # Build the manifest only after every evidence file is final.
        write_sha256_manifest(evidence)
        if work.exists():
            shutil.rmtree(work)
    return 1 if error or statuses.get("OPENSSL_VERIFIER_TRUST") != "PASS" else 0


if __name__ == "__main__":
    sys.exit(main())
