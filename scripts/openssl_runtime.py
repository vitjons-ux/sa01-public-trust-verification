"""Fail-closed static ELF closure inspection for the isolated OpenSSL verifier.

This module never executes candidate binaries.  ``readelf`` is used only to
inspect ELF metadata on the authorized hosted runner.  Runtime acceptance
still requires a later controlled binding check after all trust gates pass.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable


class RuntimeBlocked(ValueError):
    pass


@dataclass(frozen=True)
class ElfInfo:
    elf_class: str
    machine: str
    interpreter: str | None
    needed: tuple[str, ...]
    rpath: tuple[str, ...]
    runpath: tuple[str, ...]


@dataclass(frozen=True)
class RuntimeFile:
    path: Path
    package: str
    version: str
    sha256: str
    authenticated: bool


def _split_control(value: str, delimiter: str) -> list[str]:
    out: list[str] = []
    depth = 0
    start = 0
    for i, char in enumerate(value):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise RuntimeBlocked("malformed Debian dependency expression")
        elif char == delimiter and depth == 0:
            out.append(value[start:i].strip())
            start = i + 1
    if depth != 0:
        raise RuntimeBlocked("malformed Debian dependency expression")
    out.append(value[start:].strip())
    return [x for x in out if x]


def dependency_clauses(value: str) -> list[list[tuple[str, str | None, str | None]]]:
    """Parse runtime Depends/Pre-Depends; unsupported syntax fails closed."""
    result = []
    for clause in _split_control(value, ","):
        alternatives = []
        for raw in _split_control(clause, "|"):
            match = re.fullmatch(r"([a-z0-9][a-z0-9+.-]*)(?::(?:any|amd64|all))?(?:\s*\((<<|<=|=|>=|>>)\s*([^()]+)\))?", raw)
            if not match:
                raise RuntimeBlocked("unsupported Debian dependency syntax")
            alternatives.append((match.group(1), match.group(2), match.group(3).strip() if match.group(3) else None))
        result.append(alternatives)
    return result


def _version_satisfies(version: str, operator: str | None, required: str | None,
                       compare: Callable[[str, str], int]) -> bool:
    if not operator:
        return True
    assert required is not None
    order = compare(version, required)
    return {"<<": order < 0, "<=": order <= 0, "=": order == 0,
            ">=": order >= 0, ">>": order > 0}[operator]


def select_dependency_graph(*, roots: list[dict[str, str]], indexes: dict[str, list[dict[str, str]]],
                             compare: Callable[[str, str], int]) -> list[tuple[str, dict[str, str], str]]:
    """Return a complete authenticated binary package dependency closure.

    All candidate records must originate in a caller-verified Packages index.
    Alternative providers and unsatisfied/ambiguous clauses fail closed.
    """
    suite_priority = {"noble-security": 3, "noble-updates": 2, "noble": 1}
    by_name: dict[str, list[tuple[str, dict[str, str]]]] = {}
    for suite, records in indexes.items():
        for record in records:
            if record.get("Architecture") in {"amd64", "all"}:
                by_name.setdefault(record.get("Package", ""), []).append((suite, record))
    selected: dict[str, tuple[str, dict[str, str], set[str]]] = {}
    queue = [(x.get("Package", ""), x, "ROOT") for x in roots]
    while queue:
        name, exact, parent = queue.pop(0)
        if not name or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name):
            raise RuntimeBlocked("invalid runtime package identity")
        if name in selected:
            if selected[name][1].get("Version") != exact.get("Version"):
                raise RuntimeBlocked("conflicting exact versions in runtime package graph")
            selected[name][2].add(parent)
            continue
        matches = [(suite, rec) for suite, rec in by_name.get(name, [])
                   if rec.get("Version") == exact.get("Version") and
                   rec.get("Architecture") == exact.get("Architecture")]
        if not matches:
            raise RuntimeBlocked("runtime package record is absent from authenticated indexes: " + name)
        identities = {(rec.get("SHA256", "").lower(), rec.get("Filename", "")) for _, rec in matches}
        if len(identities) != 1:
            raise RuntimeBlocked("ambiguous authenticated runtime package record: " + name)
        suite, record = max(matches, key=lambda pair: suite_priority.get(pair[0], 0))
        if not re.fullmatch(r"[0-9a-f]{64}", record.get("SHA256", "")) or not record.get("Filename"):
            raise RuntimeBlocked("runtime package record lacks exact SHA256 or Filename")
        parents = {parent}
        selected[name] = (suite, record, parents)
        for field in ("Pre-Depends", "Depends"):
            for alternatives in dependency_clauses(record.get(field, "")):
                resolved = None
                for dep_name, operator, required in alternatives:
                    candidates = [(s, p) for s, p in by_name.get(dep_name, [])
                                  if p.get("Architecture") in {"amd64", "all"} and
                                  _version_satisfies(p.get("Version", ""), operator, required, compare)]
                    if candidates:
                        candidates.sort(key=lambda pair: (pair[1].get("Architecture") == "amd64",
                                                         pair[1].get("Version", "")), reverse=True)
                        # Version ordering is re-evaluated with dpkg semantics below.
                        best = candidates[0]
                        for candidate in candidates[1:]:
                            if compare(candidate[1]["Version"], best[1]["Version"]) > 0:
                                best = candidate
                        resolved = (dep_name, best[1])
                        break
                if resolved is None:
                    raise RuntimeBlocked("unresolved runtime dependency clause for " + name)
                queue.append((resolved[0], resolved[1], name))
    output = []
    for name, (suite, record, parents) in sorted(selected.items()):
        record["_Dependency-Parents"] = ",".join(sorted(parents))
        output.append((name, record, suite))
    return output


def parse_elf_info(header: str, program_headers: str, dynamic: str) -> ElfInfo:
    cls = re.search(r"^\s*Class:\s*(.+?)\s*$", header, re.M)
    machine = re.search(r"^\s*Machine:\s*(.+?)\s*$", header, re.M)
    if not cls or not machine:
        raise RuntimeBlocked("ELF header is missing class or machine")
    interp_match = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", program_headers)
    needed = tuple(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic))
    rpath = tuple(x for raw in re.findall(r"\((?:RPATH)\).*?\[([^\]]*)\]", dynamic) for x in raw.split(":"))
    runpath = tuple(x for raw in re.findall(r"\((?:RUNPATH)\).*?\[([^\]]*)\]", dynamic) for x in raw.split(":"))
    return ElfInfo(cls.group(1).strip(), machine.group(1).strip(),
                   interp_match.group(1).strip() if interp_match else None,
                   needed, rpath, runpath)


def inspect_elf(path: Path, runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run) -> ElfInfo:
    def readelf(*args: str) -> str:
        p = runner(["readelf", *args, str(path)], text=True, stdout=subprocess.PIPE,
                   stderr=subprocess.STDOUT, check=False)
        if p.returncode:
            raise RuntimeBlocked(f"readelf rejected candidate ELF metadata: {path.name}")
        return p.stdout
    return parse_elf_info(readelf("-h"), readelf("-l"), readelf("-d"))


def _inside(root: Path, path: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise RuntimeBlocked("runtime path escapes the authenticated staging root or is missing") from exc
    if not resolved.is_file():
        raise RuntimeBlocked("runtime path is not a regular file")
    return resolved


def materialize_authenticated_directory_symlink(*, source: Path, source_root: Path,
                                                destination: Path, root: Path,
                                                expected_target: str) -> str:
    """Copy one authenticated package directory alias into a staged root.

    This is for package-owned root filesystem compatibility links such as
    Ubuntu's /lib64 -> usr/lib64.  The source link must have been extracted from
    a package whose hash was checked against authenticated repository metadata.
    The target must already exist inside the staged root.  No absolute or
    parent-traversing targets are accepted.
    """
    root = root.resolve(strict=True)
    source_root = source_root.resolve(strict=True)
    try:
        if source.parent.resolve(strict=True) != source_root:
            raise RuntimeBlocked("layout symlink source is outside its authenticated package extraction root")
    except OSError as exc:
        raise RuntimeBlocked("layout symlink source is missing") from exc
    if not source.is_symlink():
        raise RuntimeBlocked("authenticated package lacks the required layout symlink")
    actual_target = os.readlink(source)
    if actual_target != expected_target:
        raise RuntimeBlocked("authenticated layout symlink target is unexpected")
    target_parts = PurePosixPath(actual_target)
    if target_parts.is_absolute() or not target_parts.parts or any(part in {"", ".", ".."} for part in target_parts.parts):
        raise RuntimeBlocked("authenticated layout symlink target has unsafe path semantics")
    try:
        if destination.parent.resolve(strict=True) != root:
            raise RuntimeBlocked("layout symlink destination is not at the staging root")
        staged_target = root.joinpath(*target_parts.parts).resolve(strict=True)
        staged_target.relative_to(root)
    except (OSError, ValueError) as exc:
        raise RuntimeBlocked("layout symlink target is missing or escapes the staging root") from exc
    if not staged_target.is_dir():
        raise RuntimeBlocked("layout symlink target is not a staged directory")
    if os.path.lexists(destination):
        raise RuntimeBlocked("layout symlink destination already exists")
    destination.symlink_to(actual_target)
    try:
        if destination.resolve(strict=True) != staged_target:
            raise RuntimeBlocked("materialized layout symlink does not resolve to its authenticated target")
    except OSError as exc:
        raise RuntimeBlocked("materialized layout symlink could not be resolved") from exc
    return actual_target


def resolve_static_graph(*, root: Path, executable: Path, interpreter: str,
                         library_dirs: Iterable[str], files: Iterable[RuntimeFile],
                         additional_roots: Iterable[Path] = (),
                         inspect: Callable[[Path], ElfInfo] = inspect_elf) -> list[dict[str, str]]:
    """Resolve the ELF dependency graph using only authenticated staged files.

    RPATH/RUNPATH and slash-containing NEEDED entries are rejected because this
    resolver intentionally supports only a controlled absolute search path.
    Unknown loader semantics therefore fail closed.
    """
    root = root.resolve(strict=True)
    by_path: dict[Path, RuntimeFile] = {}
    for item in files:
        resolved = _inside(root, item.path)
        actual = hashlib.sha256(resolved.read_bytes()).hexdigest()
        if not re.fullmatch(r"[0-9a-f]{64}", item.sha256) or actual != item.sha256:
            raise RuntimeBlocked("runtime file hash mismatch")
        if not item.authenticated:
            raise RuntimeBlocked("runtime file provider is not authenticated")
        by_path[resolved] = item
    if not by_path:
        raise RuntimeBlocked("authenticated runtime file inventory is empty")

    expected_dirs = tuple(library_dirs)
    root_exe = _inside(root, executable)
    queue = [root_exe]
    if interpreter:
        queue.append(_inside(root, root / interpreter.lstrip("/")))
    queue.extend(_inside(root, candidate) for candidate in additional_roots)
    seen: set[Path] = set()
    rows: list[dict[str, str]] = []
    while queue:
        current = _inside(root, queue.pop(0))
        if current in seen:
            continue
        seen.add(current)
        package = by_path.get(current)
        if package is None:
            raise RuntimeBlocked("ELF component has no authenticated package provenance")
        info = inspect(current)
        if info.elf_class != "ELF64" or info.machine != "Advanced Micro Devices X86-64":
            raise RuntimeBlocked("wrong ELF architecture")
        if info.rpath or info.runpath:
            raise RuntimeBlocked("unexpected ELF RPATH/RUNPATH")
        if current == root_exe and info.interpreter != interpreter:
            raise RuntimeBlocked("unexpected ELF interpreter")
        rows.append({"path": current.relative_to(root).as_posix(), "package": package.package,
                     "version": package.version, "sha256": package.sha256,
                     "elf_class": info.elf_class, "machine": info.machine,
                     "interpreter": info.interpreter or "NONE", "needed": ",".join(info.needed) or "NONE"})
        for soname in info.needed:
            if "/" in soname or soname in {"", ".", ".."}:
                raise RuntimeBlocked("DT_NEEDED entry has unsupported path semantics")
            matches = []
            for directory in expected_dirs:
                candidate = root / directory.lstrip("/") / soname
                try:
                    resolved = _inside(root, candidate)
                except RuntimeBlocked:
                    continue
                if resolved in by_path:
                    matches.append(resolved)
            matches = list(dict.fromkeys(matches))
            if len(matches) != 1:
                raise RuntimeBlocked("missing or ambiguous authenticated DT_NEEDED library: " + soname)
            queue.append(matches[0])
    return rows


def verify_configuration(path: Path, root: Path, expected_sha256: str,
                         authenticated: bool) -> str:
    """Accept only an authenticated, inert configuration file.

    This is intentionally not an OpenSSL configuration parser. Any active
    syntax (including includes, pragmas, variables, providers, engines, and
    overrides) remains blocked until a complete semantic binder is available.
    The bounded KMS candidate is validated separately by openssl_profile.py.
    """
    if path.is_symlink():
        raise RuntimeBlocked("system OpenSSL configuration is a symlink and is not bound by this check")
    resolved = _inside(root.resolve(strict=True), path)
    actual = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if not authenticated:
        raise RuntimeBlocked("OpenSSL configuration is unauthenticated")
    if actual != expected_sha256 or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise RuntimeBlocked("OpenSSL configuration hash mismatch")
    content = resolved.read_text(encoding="utf-8", errors="strict")
    active_lines = [line for line in content.splitlines()
                    if line.strip() and not line.lstrip().startswith("#")]
    if active_lines:
        raise RuntimeBlocked(
            "system OpenSSL configuration contains active syntax; full semantic binding is not implemented"
        )
    return actual
