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
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path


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
    if not values.get("Date"):
        raise EvidenceBlocked(f"{label} has no Release Date")
    date = parsedate_to_datetime(values["Date"])
    now = datetime.now(timezone.utc)
    if date > now + timedelta(minutes=5):
        raise EvidenceBlocked(f"{label} is future-dated")
    until = values.get("Valid-Until")
    if until:
        if now > parsedate_to_datetime(until):
            raise EvidenceBlocked(f"{label} is expired")
    elif max_age_hours is not None and now - date > timedelta(hours=max_age_hours):
        raise EvidenceBlocked(f"{label} lacks Valid-Until and exceeds freshness window")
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
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as stream:
            stream.write(f"evidence_dir={evidence}\n")
    work = Path(tempfile.mkdtemp(prefix="sa01-trust-bridge-"))
    statuses: dict[str, str] = {}
    error = ""
    try:
        # Debian trust is anchored to the independently pinned Trixie archive
        # and stable-release fingerprints, never to the Ubuntu runner keyring.
        keys_dir = work / "debian-keys"
        keys_dir.mkdir()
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
        for fpr in (DEBIAN_ARCHIVE_FPR, DEBIAN_STABLE_FPR):
            if fpr not in key_info:
                raise EvidenceBlocked(f"Debian key fingerprint mismatch: {fpr}")
        (evidence / "trust-anchor-pins.txt").write_text(
            f"DEBIAN_ARCHIVE_FINGERPRINT={DEBIAN_ARCHIVE_FPR}\nDEBIAN_STABLE_FINGERPRINT={DEBIAN_STABLE_FPR}\n"
            f"DEBIAN_ARCHIVE_KEY_SHA256={DEBIAN_ARCHIVE_KEY_SHA256}\n"
            "FINGERPRINT_SOURCE=https://ftp-master.debian.org/keys.html\n"
            "ARCHIVE_KEY_SHA256_SOURCE=https://lists.debian.org/debian-devel-announce/2025/04/msg00001.html\n",
            encoding="utf-8")
        debian_url = f"{DEBIAN_BASE}/dists/trixie/InRelease"
        (evidence / "debian-freshness-policy.txt").write_text(
            f"VALID_UNTIL_REQUIRED=NO\nMAX_AGE_HOURS={DEBIAN_TRIXIE_MAX_AGE_HOURS}\n"
            "RATIONALE=Debian stable InRelease omits Valid-Until; use a finite local maximum age.\n",
            encoding="utf-8")
        _, debian_release = verify_release(debian_url, keyring, (DEBIAN_ARCHIVE_FPR, DEBIAN_STABLE_FPR), evidence,
                                           "debian-trixie", "stable", "trixie",
                                           DEBIAN_TRIXIE_MAX_AGE_HOURS)
        debian_index_path = "main/binary-amd64/Packages.xz"
        debian_index = authenticated_index(f"{DEBIAN_BASE}/dists/trixie", debian_release, debian_index_path, evidence, "debian-trixie")
        debian_entry = select_package(package_stanzas(debian_index), "ubuntu-keyring", UBUNTU_KEYRING_VERSION, "all")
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

        # Verify fresh Ubuntu metadata using only the independently obtained key.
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
        ubuntu_suites = ((UBUNTU_BASE, "noble"), (UBUNTU_BASE, "noble-updates"), (UBUNTU_SECURITY, "noble-security"))
        ubuntu_indexes: dict[str, list[dict[str, str]]] = {}
        for base, suite in ubuntu_suites:
            rel_url = f"{base}/dists/{suite}/InRelease"
            _, release = verify_release(rel_url, pinned_ubuntu_ring, (UBUNTU_ARCHIVE_FPR,), evidence,
                                        f"ubuntu-{suite}", suite, "noble", None if suite == "noble" else 24)
            if "main/binary-amd64/Packages.xz" not in release_sha256_entries(release):
                raise EvidenceBlocked(f"Ubuntu {suite} Release identity/index path is not as expected")
            index_path = "main/binary-amd64/Packages.xz"
            index = authenticated_index(f"{base}/dists/{suite}", release, index_path, evidence, f"ubuntu-{suite}")
            ubuntu_indexes[suite] = package_stanzas(index)
        statuses["UBUNTU_INRELEASE_INDEPENDENT_VERIFICATION"] = "PASS_WITH_DEBIAN_PACKAGE_AND_PINNED_DEBIAN_ROOT"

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
        for name, entry in requested.items():
            deb = work / Path(entry["Filename"]).name
            data = fetch(f"{UBUNTU_SECURITY}/{entry['Filename']}", deb)
            actual = sha256_bytes(data)
            if actual != entry["SHA256"].lower():
                raise EvidenceBlocked(f"Ubuntu {name} package SHA256 mismatch")
            (evidence / f"ubuntu-{name}.sha256").write_text(
                f"PACKAGE={name}\nVERSION={entry['Version']}\nARCH={entry['Architecture']}\nEXPECTED={entry['SHA256']}\nACTUAL={actual}\nMATCH=TRUE\nSOURCE=ubuntu-noble-security-signed-Packages-index\n", encoding="utf-8")
            extract_package(deb, work / "ubuntu-packages", name, entry["Version"], "amd64", evidence, f"ubuntu-{name}")
        (evidence / "patched-package-versions.txt").write_text(
            f"OPENSSL={requested['openssl']['Version']}\nLIBSSL3T64={requested['libssl3t64']['Version']}\nMINIMUM={OPENSSL_MIN_VERSION}\n", encoding="utf-8")
        statuses["PATCHED_PACKAGES_HASH_VERIFICATION"] = "PASS"
        statuses["PATCHED_OPENSSL_VERSION"] = requested["openssl"]["Version"]
        statuses["PATCHED_LIBSSL_VERSION"] = requested["libssl3t64"]["Version"]
        statuses["OPENSSL_RUNTIME_CLOSURE"] = "BLOCKED_PENDING_TRANSITIVE_DEPENDENCY_AUTHENTICATION_AND_STATIC_RESOLUTION"
        statuses["OPENSSL_ADVISORY_CLEARANCE"] = "BLOCKED_PENDING_CURRENT_OVAL_AND_RUNTIME_APPLICABILITY_RECONCILIATION"
        statuses["OPENSSL_VERIFIER_TRUST"] = "BLOCKED"
    except Exception as exc:  # Evidence is still uploaded with an explicit blocker.
        error = f"{type(exc).__name__}: {exc}"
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
        (evidence / "trust-gate-status.txt").write_text(
            "\n".join(f"{key}={value}" for key, value in sorted(statuses.items())) +
            (f"\nBLOCKER={error}" if error else "") + "\n", encoding="utf-8")
        files = sorted(p for p in evidence.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
        (evidence / "SHA256SUMS").write_text(
            "".join(f"{sha256(p.read_bytes()).hexdigest()}  ./{p.relative_to(evidence).as_posix()}\n" for p in files),
            encoding="utf-8")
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
        if work.exists():
            shutil.rmtree(work)
    return 1 if error or statuses.get("OPENSSL_VERIFIER_TRUST") != "PASS" else 0


if __name__ == "__main__":
    sys.exit(main())
