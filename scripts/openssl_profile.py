"""Static contract for a bounded OpenSSL 3 KMS verification profile.

This module never executes OpenSSL. It recognizes one exact inert configuration
candidate and describes the environment that a separately authorized future
execution would have to control.
"""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path


PROFILE_BYTES = (
    b"# JARVIS Route B bounded KMS verification profile candidate.\n"
    b"# Intentionally contains no active directives, includes, providers, or engines.\n"
    b"# Runtime use still requires the exact authenticated binary, libraries, provider,\n"
    b"# key, signature, and an explicitly controlled empty environment.\n"
)


class KMSProfileBlocked(ValueError):
    """Raised when the bounded profile differs from the reviewed inert form."""


def inspect_bounded_kms_profile(path: Path) -> str:
    """Return the candidate SHA-256 only for the exact inert regular file."""
    try:
        if path.is_symlink() or not path.is_file():
            raise KMSProfileBlocked("bounded KMS profile is not a regular non-symlink file")
        content = path.read_bytes()
    except OSError as exc:
        raise KMSProfileBlocked("bounded KMS profile could not be read") from exc
    if content != PROFILE_BYTES:
        raise KMSProfileBlocked("bounded KMS profile differs from the exact inert candidate")
    return sha256(content).hexdigest()


def bounded_kms_profile_evidence(path: Path, *, runtime_graph: list[dict[str, str]],
                                 provider_rows: list[dict[str, str]]) -> str:
    """Build documentary evidence; all execution-dependent fields stay blocked."""
    digest = inspect_bounded_kms_profile(path)
    executables = [row for row in runtime_graph if row.get("path") == "usr/bin/openssl"]
    defaults = [row for row in provider_rows if Path(row.get("path", "")).name == "default.so"]
    authenticated_defaults = [row for row in runtime_graph if defaults and row.get("path") == defaults[0]["path"]]
    if len(executables) != 1 or len(defaults) != 1 or len(authenticated_defaults) != 1:
        raise KMSProfileBlocked("authenticated OpenSSL executable or unique default provider module is unresolved")
    if any(defaults[0].get(field) != authenticated_defaults[0].get(field)
           for field in ("package", "version", "sha256")):
        # The provider row and ELF graph row must agree on the package-bound file identity.
        raise KMSProfileBlocked("default provider is not bound to the authenticated ELF runtime graph")
    loader_name = Path(executables[0].get("interpreter", "")).name
    loaders = [row for row in runtime_graph if Path(row.get("path", "")).name == loader_name]
    if not loader_name or len(loaders) != 1:
        raise KMSProfileBlocked("authenticated ELF interpreter identity is unresolved or ambiguous")
    return (
        "PROFILE_STATUS=STATIC_CANDIDATE_VALID; EXECUTION_NOT_RUN\n"
        "PROFILE_PATH=profiles/openssl-kms-minimal.cnf\n"
        f"PROFILE_SHA256={digest}\n"
        "SCOPE=KMS_SIGNATURE_MATHEMATICS_ONLY\n"
        "SYSTEM_OPENSSL_CONFIGURATION=SEPARATE_AND_NOT_ACCEPTED\n"
        "OPENSSL_CONF=EXACT_PROFILE_PATH_REQUIRED\n"
        "OPENSSL_CONF_INCLUDE=UNSET_IN_EMPTY_ENVIRONMENT\n"
        "OPENSSL_ENGINES=UNSET_IN_EMPTY_ENVIRONMENT\n"
        f"OPENSSL_EXECUTABLE={executables[0]['path']}\t{executables[0]['package']}\t{executables[0]['version']}\t{executables[0]['sha256']}\n"
        f"DEFAULT_PROVIDER_MODULE={defaults[0]['path']}\t{defaults[0]['package']}\t{defaults[0]['version']}\t{defaults[0]['sha256']}\n"
        "OPENSSL_MODULES=AUTHENTICATED_RUNTIME_ROOT/" + str(Path(defaults[0]["path"]).parent).replace("\\", "/") + "\n"
        "PROVIDER=default; PROVIDER_PATH=AUTHENTICATED_RUNTIME_ROOT/" + str(Path(defaults[0]["path"]).parent).replace("\\", "/") + "\n"
        f"OPENSSL_PT_INTERP={executables[0].get('interpreter', 'NOT_RECORDED')}\n"
        f"AUTHENTICATED_LOADER={loaders[0]['path']}\t{loaders[0]['package']}\t{loaders[0]['version']}\t{loaders[0]['sha256']}\n"
        "AUTHENTICATED_RUNTIME_LIBRARY_DIRS=/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu\n"
        "PROPERTY_QUERY=provider=default\n"
        "LD_LIBRARY_PATH=UNSET; LOADER_LIBRARY_PATH=ONLY_AUTHENTICATED_RUNTIME_LIBRARY_DIRS_ABOVE\n"
        "LD_PRELOAD=UNSET; LD_AUDIT=UNSET; ENVIRONMENT=env -i ALLOWLIST_ONLY\n"
        "UNSET_ENVIRONMENT=OPENSSL_CONF_INCLUDE,OPENSSL_ENGINES,LD_PRELOAD,LD_AUDIT,OPENSSL_TRACE,OPENSSL_CONFIG\n"
        "COMMAND_TEMPLATE=/usr/bin/env -i HOME=/nonexistent LANG=C LC_ALL=C OPENSSL_CONF=<repo>/profiles/openssl-kms-minimal.cnf OPENSSL_MODULES=<authenticated-runtime-root>/"
        + str(Path(defaults[0]["path"]).parent).replace("\\", "/")
        + " <authenticated-runtime-root>/"
        + loaders[0]["path"]
        + " --inhibit-cache --library-path <authenticated-runtime-root>/lib/x86_64-linux-gnu:<authenticated-runtime-root>/usr/lib/x86_64-linux-gnu <authenticated-runtime-root>/usr/bin/openssl dgst -sha256 -verify <TUF-bound-public-key> -provider default -provider-path <authenticated-runtime-root>/"
        + str(Path(defaults[0]["path"]).parent).replace("\\", "/")
        + " -propquery provider=default -signature <authenticated-signature> <artifact>\n"
        + "INTENDED_DIGEST=SHA-256_FROM_EXISTING_WORKFLOW_SOURCE_ONLY\n"
        + "KMS_PUBLIC_KEY_FILE=NOT_PRESENT_IN_CURRENT_WORKFLOW_SOURCE_TREE\n"
        + "KMS_SIGNATURE_FILE=NOT_PRESENT_IN_CURRENT_WORKFLOW_SOURCE_TREE\n"
        + "KMS_KEY_TYPE_AND_PARAMETERS=NOT_ESTABLISHED\n"
        + "KMS_SIGNATURE_ENCODING=NOT_ESTABLISHED\n"
        + "TUF_KEY_BINDING=NOT_ESTABLISHED\n"
        + "CRYPTOGRAPHIC_VERIFICATION=NOT_RUN\n"
    )
