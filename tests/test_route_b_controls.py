import json
import hashlib
import lzma
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scripts.route_b_controls import GateBlocked, final_status, kms_status, parse_osv_batch, security_status
from scripts.openssl_trust_bridge import (DEBIAN_TRIXIE_MAX_AGE_HOURS, EvidenceBlocked, cleartext_body, package_stanzas,
                                          release_sha256_entries, select_package, validate_gpgv_status, validate_release_freshness,
                                          write_sha256_manifest, pinned_signing_key_status)
from scripts.openssl_runtime import (ElfInfo, RuntimeBlocked, RuntimeFile, dependency_clauses,
                                     materialize_authenticated_directory_symlink,
                                     resolve_static_graph, select_dependency_graph)
from scripts.openssl_advisory import (AdvisoryBlocked, DatasetRecord, dataset_status, oval_generator_timestamp,
                                      oval_document_metadata, timestamp_utc_interval, canonical_vex_disposition,
                                      require_dataset_set, validate_evaluator_result, verifier_gate)
from scripts.openssl_profile import (KMSProfileBlocked, inspect_bounded_kms_profile,
                                     bounded_kms_profile_evidence)
from scripts.route_b_summary import oval_freshness_details
from scripts.openssl_observability import StageJournal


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

    def test_debian_to_ubuntu_bridge_is_the_openssl_workflow_entrypoint(self):
        from pathlib import Path
        workflow = Path(".github/workflows/route-b-openssl.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/openssl_trust_bridge.py", workflow)
        self.assertIn("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", workflow)
        self.assertNotIn("openssl dgst", workflow)
        self.assertNotIn("cosign ", workflow)

    def test_clear_signed_release_body_extraction(self):
        value = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
                 "Suite: noble\nCodename: noble\n\n"
                 "-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n")
        self.assertEqual(cleartext_body(value.encode()), "Suite: noble\nCodename: noble\n")

    def test_immutable_noble_release_uses_signed_provenance_not_finite_freshness(self):
        values = {"Date": "Thu, 25 Apr 2024 15:11:21 UTC"}
        now = datetime(2026, 12, 18, tzinfo=timezone.utc)
        validate_release_freshness(values, "ubuntu-noble", now, None)
        with self.assertRaises(EvidenceBlocked):
            validate_release_freshness(values, "ubuntu-noble-security", now, DEBIAN_TRIXIE_MAX_AGE_HOURS)
        values["Valid-Until"] = "Fri, 26 Apr 2024 15:11:21 UTC"
        with self.assertRaises(EvidenceBlocked):
            validate_release_freshness(values, "ubuntu-noble", now, None)

    def test_release_sha256_duplicate_path_blocks(self):
        release = "SHA256:\n " + "a" * 64 + " 10 main/binary-amd64/Packages.xz\n " + "b" * 64 + " 10 main/binary-amd64/Packages.xz\nMD5Sum:\n"
        with self.assertRaises(EvidenceBlocked):
            release_sha256_entries(release)

    def test_signed_package_index_selects_exact_keyring_record(self):
        source = ("Package: ubuntu-keyring\nVersion: 2023.11.28.1-0.2\nArchitecture: all\n"
                  "Filename: pool/main/u/ubuntu-keyring/ubuntu-keyring_2023.11.28.1-0.2_all.deb\n"
                  "SHA256: " + "a" * 64 + "\n\n")
        entries = package_stanzas(lzma.compress(source.encode()))
        selected = select_package(entries, "ubuntu-keyring", "2023.11.28.1-0.2", "all")
        self.assertEqual(selected["SHA256"], "a" * 64)

    def test_duplicate_exact_package_records_block(self):
        record = {"Package": "openssl", "Version": "3.0.13-0ubuntu3.18", "Architecture": "amd64",
                  "Filename": "pool/main/o/openssl/openssl.deb", "SHA256": "a" * 64}
        with self.assertRaises(EvidenceBlocked):
            select_package([record, dict(record)], "openssl", "3.0.13-0ubuntu3.18", "amd64")

    def test_pinned_gpgv_signatures_pass(self):
        fprs = ("A" * 40, "B" * 40)
        output = f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fprs[0]}\n[GNUPG:] VALIDSIG {fprs[1]} 2026-01-01 1 0 4 0 22 8 01 {fprs[1]}\n"
        result = validate_gpgv_status(output, 0, fprs)
        self.assertEqual(result["valid_pinned_signatures"], 2)
        self.assertEqual(result["ignored_unknown_signatures"], 0)

    def test_unknown_additional_gpgv_signature_is_limited_not_trusted(self):
        fprs = ("A" * 40, "B" * 40)
        output = (f"[GNUPG:] ERRSIG 6ED0E7B82643E131 1 8 01 1795252580 9 4CB50190207B4758A3F73A796ED0E7B82643E131\n"
                  "[GNUPG:] NO_PUBKEY 6ED0E7B82643E131\n"
                  f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fprs[0]}\n"
                  f"[GNUPG:] VALIDSIG {fprs[1]} 2026-01-01 1 0 4 0 22 8 01 {fprs[1]}\n")
        result = validate_gpgv_status(output, 2, fprs)
        self.assertEqual(result["ignored_unknown_signatures"], 1)

    def test_missing_pinned_gpgv_signature_blocks(self):
        fpr = "A" * 40
        output = f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fpr}\n"
        with self.assertRaises(EvidenceBlocked):
            validate_gpgv_status(output, 0, (fpr, "B" * 40))


class OpenSSLRuntimeAndAdvisoryControls(unittest.TestCase):
    def test_stage_failure_retains_sanitized_diagnostic_and_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = StageJournal(root / "stage-execution.json")
            journal.start("CONFIGURATION_VERIFICATION", "configuration-proof.txt")
            private_path = str(root / "runner-private" / "config.txt")
            journal.finish("CONFIGURATION_VERIFICATION", "BLOCKED", error_category="RuntimeBlocked",
                           diagnostic=f"RuntimeBlocked: invalid path {private_path}",
                           traceback_text=f"Traceback (most recent call last):\n  File \"{private_path}\"",
                           diagnostic_roots=(str(root),))
            row = json.loads((root / "stage-execution.json").read_text(encoding="utf-8"))["stages"]["CONFIGURATION_VERIFICATION"]
            self.assertIn("[RUNNER_PATH]", row["diagnostic"])
            self.assertIn("[RUNNER_PATH]", row["traceback"])
            self.assertNotIn(str(root), json.dumps(row))

    def test_oval_generator_timestamp_is_read_from_namespaced_generator(self):
        xml = (b'<oval_definitions xmlns="urn:oval:test"><generator><schema_version>5.11.2</schema_version><timestamp>'
               b'2026-12-18T06:00:00Z</timestamp></generator></oval_definitions>')
        self.assertEqual(oval_generator_timestamp(xml), "2026-12-18T06:00:00Z")
        metadata = oval_document_metadata(xml)
        self.assertEqual(metadata.schema_versions, ("5.11.2",))
        self.assertEqual(metadata.timestamp_type, "xsd:dateTime")

    def test_oval_missing_or_ambiguous_generator_timestamp_blocks(self):
        for xml in (
            b'<oval_definitions xmlns="urn:oval:test"><generator><schema_version>5.11.2</schema_version></generator></oval_definitions>',
            b'<oval_definitions xmlns="urn:oval:test"><generator><schema_version>5.11.2</schema_version><timestamp>2026-01-01T00:00:00Z</timestamp>'
            b'<timestamp>2026-01-02T00:00:00Z</timestamp></generator></oval_definitions>',
        ):
            with self.subTest(xml=xml), self.assertRaises(AdvisoryBlocked):
                oval_generator_timestamp(xml)

    def test_oval_timestamp_with_explicit_timezone_passes_freshness(self):
        now = datetime(2026, 12, 18, 6, tzinfo=timezone.utc)
        record = DatasetRecord("https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2",
                               "2026-12-18T06:00:00Z", "2026-12-18T06:00:00Z", "a" * 64,
                               "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE", ("5.11.2",))
        self.assertEqual(dataset_status(record, now=now, max_age=timedelta(hours=24)),
                         "FRESH_WITH_HTTPS_AUTHENTICATION_LIMITATION")

    def test_oval_timestamp_without_timezone_interval_exceeds_freshness_envelope(self):
        now = datetime(2026, 12, 18, 6, tzinfo=timezone.utc)
        record = DatasetRecord("https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2",
                               "2026-12-18T06:00:00Z", "2026-12-18T06:00:00", "a" * 64,
                               "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE", ("5.11.2",))
        with self.assertRaisesRegex(AdvisoryBlocked, "uncertainty interval exceeds the configured freshness envelope"):
            dataset_status(record, now=now, max_age=timedelta(hours=24))

    def test_oval_timestamp_without_timezone_cannot_be_made_fresh_by_nominal_time(self):
        now = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
        record = DatasetRecord("https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2",
                               "2026-12-18T12:00:00Z", "2026-12-18T00:00:00", "a" * 64,
                               "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE", ("5.11.2",))
        with self.assertRaisesRegex(AdvisoryBlocked, "uncertainty interval exceeds the configured freshness envelope"):
            dataset_status(record, now=now, max_age=timedelta(hours=24))

    def test_oval_explicit_future_timestamp_blocks(self):
        now = datetime(2026, 12, 18, 6, tzinfo=timezone.utc)
        record = DatasetRecord("https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2",
                               "2026-12-18T06:00:00Z", "2026-12-18T06:06:00Z", "b" * 64,
                               "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE", ("5.11.2",))
        with self.assertRaisesRegex(AdvisoryBlocked, "generation interval reaches future"):
            dataset_status(record, now=now, max_age=timedelta(hours=24))

    def test_oval_explicit_stale_timestamp_blocks(self):
        now = datetime(2026, 12, 18, 6, tzinfo=timezone.utc)
        record = DatasetRecord("https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2",
                               "2026-12-18T06:00:00Z", "2026-12-17T05:59:00Z", "c" * 64,
                               "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE", ("5.11.2",))
        with self.assertRaisesRegex(AdvisoryBlocked, "generation interval is stale"):
            dataset_status(record, now=now, max_age=timedelta(hours=24))

    def test_oval_timezone_interval_uses_w3c_fourteen_hour_limit(self):
        start, end = timestamp_utc_interval("2026-12-18T14:00:00+14:00")
        self.assertEqual(start, datetime(2026, 12, 18, 0, tzinfo=timezone.utc))
        self.assertEqual(end, start)
        with self.assertRaisesRegex(AdvisoryBlocked, "maximum offset"):
            timestamp_utc_interval("2026-12-18T14:01:00+14:01")

    def test_ubuntu_vex_status_requires_one_known_exact_disposition(self):
        self.assertEqual(canonical_vex_disposition(["fixed"]), "SUPPLEMENTARY_FIXED")
        self.assertEqual(canonical_vex_disposition(["affected"]), "BLOCKED_AFFECTED")
        for statuses in ([], ["fixed", "not_affected"], ["unknown"]):
            with self.subTest(statuses=statuses), self.assertRaises(AdvisoryBlocked):
                canonical_vex_disposition(statuses)

    def test_inert_profile_hash_is_bound_to_exact_content_and_regular_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "openssl-kms-minimal.cnf"
            from scripts.openssl_profile import PROFILE_BYTES
            path.write_bytes(PROFILE_BYTES)
            digest = inspect_bounded_kms_profile(path)
            self.assertEqual(digest, hashlib.sha256(PROFILE_BYTES).hexdigest())
            path.write_bytes(PROFILE_BYTES + b"openssl_conf=override\n")
            with self.assertRaises(KMSProfileBlocked):
                inspect_bounded_kms_profile(path)

    def test_profile_symlink_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.cnf"
            target.write_text("# inert\n", encoding="utf-8")
            link = root / "profile.cnf"
            link.symlink_to(target)
            with self.assertRaises(KMSProfileBlocked):
                inspect_bounded_kms_profile(link)

    def test_bounded_profile_binds_builtin_default_provider_to_libcrypto(self):
        from scripts.openssl_profile import PROFILE_BYTES
        runtime_graph = [
            {"path": "usr/bin/openssl", "package": "openssl", "version": "3.0.13-0ubuntu3.6",
             "sha256": "a" * 64, "interpreter": "/lib64/ld-linux-x86-64.so.2"},
            {"path": "usr/lib/x86_64-linux-gnu/libcrypto.so.3.0.13", "package": "libssl3t64",
             "version": "3.0.13-0ubuntu3.6", "sha256": "b" * 64},
            {"path": "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "package": "libc6",
             "version": "2.39-0ubuntu8.4", "sha256": "c" * 64},
        ]
        provider_rows = [{"path": "usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so",
                          "package": "libssl3t64", "version": "3.0.13-0ubuntu3.6", "sha256": "d" * 64}]
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "openssl-kms-minimal.cnf"
            profile.write_bytes(PROFILE_BYTES)
            evidence = bounded_kms_profile_evidence(profile, runtime_graph=runtime_graph,
                                                    provider_rows=provider_rows)
        self.assertIn("DEFAULT_PROVIDER=BUILT_IN_TO_AUTHENTICATED_LIBCRYPTO", evidence)
        self.assertIn("LIBCRYPTO=usr/lib/x86_64-linux-gnu/libcrypto.so.3.0.13", evidence)
        self.assertIn("OPENSSL_MODULES=UNSET", evidence)
        self.assertIn("-provider default", evidence)
        self.assertNotIn("-provider-path", evidence)

    def test_bounded_profile_blocks_loadable_default_provider_ambiguity(self):
        from scripts.openssl_profile import PROFILE_BYTES
        runtime_graph = [
            {"path": "usr/bin/openssl", "package": "openssl", "version": "3.0.13",
             "sha256": "a" * 64, "interpreter": "/lib/ld-linux-x86-64.so.2"},
            {"path": "usr/lib/x86_64-linux-gnu/libcrypto.so.3.0.13", "package": "libssl3t64",
             "version": "3.0.13", "sha256": "b" * 64},
            {"path": "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "package": "libc6",
             "version": "2.39", "sha256": "c" * 64},
        ]
        providers = [{"path": "usr/lib/x86_64-linux-gnu/ossl-modules/default.so"}]
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "openssl-kms-minimal.cnf"
            profile.write_bytes(PROFILE_BYTES)
            with self.assertRaisesRegex(KMSProfileBlocked, "default.so"):
                bounded_kms_profile_evidence(profile, runtime_graph=runtime_graph,
                                              provider_rows=providers)

    def test_oval_freshness_summary_exposes_each_feed_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            (evidence / "ubuntu-noble-cve-oval.txt").write_text(
                "OVAL_SCHEMA_VERSIONS=5.12.1\nGENERATOR_TIMESTAMP_TYPE=xsd:dateTime\n"
                "GENERATOR_TIMESTAMP=2026-12-18T08:00:00\nGENERATION_UTC_INTERVAL=[2026-12-17T18:00:00+00:00,2026-12-18T22:00:00+00:00]\n"
                "FRESHNESS=BLOCKED\nFRESHNESS_BLOCKER=OVAL generation interval is stale\n", encoding="utf-8")
            (evidence / "ubuntu-noble-usn-oval.txt").write_text(
                "OVAL_SCHEMA_VERSIONS=5.12.1\nGENERATOR_TIMESTAMP_TYPE=xsd:dateTime\n"
                "GENERATOR_TIMESTAMP=2026-12-18T09:00:00Z\nGENERATION_UTC_INTERVAL=[2026-12-18T09:00:00+00:00,2026-12-18T09:00:00+00:00]\n"
                "FRESHNESS=FRESH_WITH_HTTPS_AUTHENTICATION_LIMITATION\n", encoding="utf-8")
            details = oval_freshness_details(evidence)
        self.assertEqual(len(details), 2)
        self.assertIn("OVAL generation interval is stale", details[0])
        self.assertIn("blocker=", details[0])
        self.assertIn("FRESH_WITH_HTTPS_AUTHENTICATION_LIMITATION", details[1])

    def test_manifest_covers_files_created_after_status_collection(self):
        tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name)
        (root / "trust-gate-status.txt").write_text("BLOCKED\n", encoding="utf-8")
        (root / "runner-keyring-comparison.txt").write_text("comparison only\n", encoding="utf-8")
        try:
            self.assertEqual(write_sha256_manifest(root), 2)
            rows = (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(rows), 2)
            self.assertIn("./runner-keyring-comparison.txt", "\n".join(rows))
            self.assertIn("./trust-gate-status.txt", "\n".join(rows))
        finally: tmp.cleanup()

    def test_debian_signing_key_primary_fingerprint_and_usage_are_checked(self):
        fpr = "A" * 40
        pub = ":".join(["pub", "-", "4096", "1", "KEYID", "1700000000", "", "", "", "", "", "scSC"])
        listing = f"{pub}:\nfpr:::::::::{fpr}:\n"
        status = pinned_signing_key_status(listing, fpr)
        self.assertEqual((status["fingerprint"], status["bits"], status["algorithm"]), (fpr, "4096", "1"))

    def test_expired_debian_signing_key_blocks(self):
        fpr = "A" * 40
        expired = str(int(datetime.now(timezone.utc).timestamp()) - 60)
        pub = ":".join(["pub", "e", "4096", "1", "KEYID", "1600000000", expired, "", "", "", "", "scSC"])
        listing = f"{pub}:\nfpr:::::::::{fpr}:\n"
        with self.assertRaises(EvidenceBlocked):
            pinned_signing_key_status(listing, fpr)

    def _runtime_fixture(self, *, include_lib=True, info_overrides=None, bad_hash=False, unauth_lib=False):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        files = {}
        for rel, content, package in (("usr/bin/openssl", b"elf-executable", "openssl"),
                                      ("lib64/ld-linux-x86-64.so.2", b"elf-loader", "libc6"),
                                      ("lib/x86_64-linux-gnu/libc.so.6", b"elf-libc", "libc6")):
            if rel.endswith("libc.so.6") and not include_lib:
                continue
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            if bad_hash and rel.endswith("libc.so.6"):
                digest = "0" * 64
            files[path] = RuntimeFile(path, package, "1.0", digest,
                                      not (unauth_lib and rel.endswith("libc.so.6")))
        def inspect(path):
            name = path.name
            if name == "openssl":
                return (info_overrides or {}).get("openssl", ElfInfo("ELF64", "Advanced Micro Devices X86-64",
                        "/lib64/ld-linux-x86-64.so.2", ("libc.so.6",), (), ()))
            return (info_overrides or {}).get(name, ElfInfo("ELF64", "Advanced Micro Devices X86-64", None, (), (), ()))
        return tmp, root, list(files.values()), inspect

    def test_runtime_missing_transitive_library_blocks(self):
        tmp, root, files, inspect = self._runtime_fixture(include_lib=False)
        try:
            with self.assertRaises(RuntimeBlocked):
                resolve_static_graph(root=root, executable=root / "usr/bin/openssl",
                    interpreter="/lib64/ld-linux-x86-64.so.2", library_dirs=("/lib/x86_64-linux-gnu",),
                    files=files, inspect=inspect)
        finally: tmp.cleanup()

    def test_authenticated_ubuntu_interpreter_layout_alias_resolves_inside_staging_root(self):
        tmp = tempfile.TemporaryDirectory(); base = Path(tmp.name)
        source_root = base / "authenticated-base-files"
        source_root.mkdir()
        (source_root / "lib64").symlink_to("usr/lib64")
        runtime_root = base / "runtime-root"
        (runtime_root / "usr/lib64").mkdir(parents=True)
        try:
            target = materialize_authenticated_directory_symlink(
                source=source_root / "lib64", source_root=source_root,
                destination=runtime_root / "lib64", root=runtime_root,
                expected_target="usr/lib64")
            self.assertEqual(target, "usr/lib64")
            self.assertTrue((runtime_root / "lib64").is_symlink())
            self.assertEqual((runtime_root / "lib64").resolve(strict=True), (runtime_root / "usr/lib64").resolve(strict=True))
        finally: tmp.cleanup()

    def test_authenticated_interpreter_layout_alias_rejects_parent_traversal(self):
        tmp = tempfile.TemporaryDirectory(); base = Path(tmp.name)
        source_root = base / "authenticated-base-files"
        source_root.mkdir()
        (source_root / "lib64").symlink_to("../outside")
        runtime_root = base / "runtime-root"
        (runtime_root / "usr/lib64").mkdir(parents=True)
        try:
            with self.assertRaises(RuntimeBlocked):
                materialize_authenticated_directory_symlink(
                    source=source_root / "lib64", source_root=source_root,
                    destination=runtime_root / "lib64", root=runtime_root,
                    expected_target="../outside")
        finally: tmp.cleanup()

    def test_runtime_wrong_elf_architecture_blocks(self):
        bad = ElfInfo("ELF64", "AArch64", "/lib64/ld-linux-x86-64.so.2", ("libc.so.6",), (), ())
        tmp, root, files, inspect = self._runtime_fixture(info_overrides={"openssl": bad})
        try:
            with self.assertRaises(RuntimeBlocked):
                resolve_static_graph(root=root, executable=root / "usr/bin/openssl", interpreter="/lib64/ld-linux-x86-64.so.2",
                    library_dirs=("/lib/x86_64-linux-gnu",), files=files, inspect=inspect)
        finally: tmp.cleanup()

    def test_runtime_unexpected_interpreter_blocks(self):
        bad = ElfInfo("ELF64", "Advanced Micro Devices X86-64", "/tmp/ld.so", ("libc.so.6",), (), ())
        tmp, root, files, inspect = self._runtime_fixture(info_overrides={"openssl": bad})
        try:
            with self.assertRaises(RuntimeBlocked):
                resolve_static_graph(root=root, executable=root / "usr/bin/openssl", interpreter="/lib64/ld-linux-x86-64.so.2",
                    library_dirs=("/lib/x86_64-linux-gnu",), files=files, inspect=inspect)
        finally: tmp.cleanup()

    def test_runtime_library_hash_mismatch_blocks(self):
        tmp, root, files, inspect = self._runtime_fixture(bad_hash=True)
        try:
            with self.assertRaises(RuntimeBlocked):
                resolve_static_graph(root=root, executable=root / "usr/bin/openssl", interpreter="/lib64/ld-linux-x86-64.so.2",
                    library_dirs=("/lib/x86_64-linux-gnu",), files=files, inspect=inspect)
        finally: tmp.cleanup()

    def test_runtime_unauthenticated_provider_blocks(self):
        tmp, root, files, inspect = self._runtime_fixture(unauth_lib=True)
        try:
            with self.assertRaises(RuntimeBlocked):
                resolve_static_graph(root=root, executable=root / "usr/bin/openssl", interpreter="/lib64/ld-linux-x86-64.so.2",
                    library_dirs=("/lib/x86_64-linux-gnu",), files=files, inspect=inspect)
        finally: tmp.cleanup()

    def test_runtime_unexpected_library_search_path_blocks(self):
        bad = ElfInfo("ELF64", "Advanced Micro Devices X86-64", "/lib64/ld-linux-x86-64.so.2",
                      ("libc.so.6",), ("/tmp/untrusted",), ())
        tmp, root, files, inspect = self._runtime_fixture(info_overrides={"openssl": bad})
        try:
            with self.assertRaises(RuntimeBlocked):
                resolve_static_graph(root=root, executable=root / "usr/bin/openssl", interpreter="/lib64/ld-linux-x86-64.so.2",
                    library_dirs=("/lib/x86_64-linux-gnu",), files=files, inspect=inspect)
        finally: tmp.cleanup()

    def test_untrusted_openssl_configuration_blocks(self):
        tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name); conf = root / "etc/ssl/openssl.cnf"
        conf.parent.mkdir(parents=True); conf.write_text("# controlled\n", encoding="utf-8")
        try:
            from scripts.openssl_runtime import verify_configuration
            with self.assertRaises(RuntimeBlocked):
                verify_configuration(conf, root, hashlib.sha256(conf.read_bytes()).hexdigest(), False)
        finally: tmp.cleanup()

    def test_authenticated_inert_configuration_resolves_under_runtime_root(self):
        from scripts.openssl_runtime import verify_configuration
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conf = root / "etc/ssl/openssl.cnf"
            conf.parent.mkdir(parents=True)
            conf.write_text("# no active OpenSSL directives\n\n", encoding="utf-8")
            digest = hashlib.sha256(conf.read_bytes()).hexdigest()
            self.assertEqual(verify_configuration(conf, root, digest, True), digest)

    def test_system_configuration_active_constructs_fail_closed(self):
        from scripts.openssl_runtime import verify_configuration
        active_configs = (
            ".include = /etc/ssl/conf.d",
            "openssl_conf = openssl_init",
            "[provider_sect]\ndefault = default_sect\n",
            "dynamic_path = ${MODULE_PATH}",
            "engines = engine_section",
            "default_properties = fips=yes",
            "openssl_conf = first\nopenssl_conf = second",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conf = root / "openssl.cnf"
            for content in active_configs:
                with self.subTest(content=content):
                    conf.write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeBlocked, "full semantic binding"):
                        verify_configuration(conf, root, hashlib.sha256(conf.read_bytes()).hexdigest(), True)

    def test_configuration_symlink_escape_blocks(self):
        from scripts.openssl_runtime import verify_configuration
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "runtime"
            root.mkdir()
            outside = base / "outside.cnf"
            outside.write_text("# outside\n", encoding="utf-8")
            link = root / "openssl.cnf"
            link.symlink_to(outside)
            with self.assertRaises(RuntimeBlocked):
                verify_configuration(link, root, hashlib.sha256(outside.read_bytes()).hexdigest(), True)

    def test_dependency_parser_rejects_architecture_conditions(self):
        with self.assertRaises(RuntimeBlocked):
            dependency_clauses("libc6 [arm64]")

    def test_runtime_package_graph_resolves_authenticated_exact_dependencies(self):
        root = {"Package": "openssl", "Version": "1.0", "Architecture": "amd64",
                "Filename": "pool/openssl.deb", "SHA256": "a" * 64,
                "Depends": "libc6 (>= 1.0), libssl3t64 (>= 1.0)"}
        libc = {"Package": "libc6", "Version": "2.0", "Architecture": "amd64",
                "Filename": "pool/libc.deb", "SHA256": "b" * 64, "Depends": ""}
        ssl = {"Package": "libssl3t64", "Version": "2.0", "Architecture": "amd64",
               "Filename": "pool/ssl.deb", "SHA256": "c" * 64, "Depends": "libc6 (>= 1.0)"}
        def compare(left, right):
            return (left > right) - (left < right)
        graph = select_dependency_graph(roots=[root], indexes={"noble-security": [root, libc, ssl]}, compare=compare)
        self.assertEqual({name for name, _, _ in graph}, {"openssl", "libc6", "libssl3t64"})
        self.assertIn("openssl", next(record for name, record, _ in graph if name == "libc6")["_Dependency-Parents"])

    def test_runtime_package_graph_missing_dependency_blocks(self):
        root = {"Package": "openssl", "Version": "1.0", "Architecture": "amd64",
                "Filename": "pool/openssl.deb", "SHA256": "a" * 64, "Depends": "missing-runtime-lib"}
        with self.assertRaises(RuntimeBlocked):
            select_dependency_graph(roots=[root], indexes={"noble-security": [root]},
                                    compare=lambda left, right: (left > right) - (left < right))

    def test_missing_advisory_evaluator_result_blocks(self):
        with self.assertRaises(AdvisoryBlocked):
            validate_evaluator_result(None, dataset_hashes={"a" * 64}, inventory={("openssl", "1", "amd64")},
                                      accepted_evaluator_sha256=None)

    def test_stale_oval_dataset_blocks(self):
        now = datetime.now(timezone.utc)
        record = DatasetRecord("https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2", (now - timedelta(days=2)).isoformat(),
            (now - timedelta(days=2)).isoformat(), "a" * 64, "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE", ("5.11.2",))
        with self.assertRaisesRegex(AdvisoryBlocked, "generation interval is stale"):
            dataset_status(record, now=now, max_age=timedelta(hours=24))

    def test_missing_required_oval_dataset_blocks(self):
        with self.assertRaises(AdvisoryBlocked):
            require_dataset_set({"cve": DatasetRecord("https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2", "2026-12-18T00:00:00Z",
                "2026-12-18T00:00:00Z", "a" * 64, "HTTPS_OFFICIAL_SOURCE; NO_DETACHED_SIGNATURE")}, {"cve", "usn"})

    def test_unresolved_applicable_advisory_blocks(self):
        inventory = {("openssl", "1", "amd64")}
        result = {"evaluator_sha256": "b" * 64, "dataset_sha256s": ["a" * 64],
            "evaluated_inventory": [{"package": "openssl", "version": "1", "architecture": "amd64", "status": "affected"}],
            "incomplete_definitions": 0, "unsupported_tests": 0, "unknown_results": 0,
            "unresolved_applicable_advisories": 1}
        with self.assertRaises(AdvisoryBlocked):
            validate_evaluator_result(result, dataset_hashes={"a" * 64}, inventory=inventory,
                                      accepted_evaluator_sha256="b" * 64)

    def test_incomplete_oval_evaluation_blocks(self):
        result = {"evaluator_sha256": "b" * 64, "dataset_sha256s": ["a" * 64],
            "evaluated_inventory": [{"package": "openssl", "version": "1", "architecture": "amd64", "status": "not_affected"}],
            "incomplete_definitions": 2, "unsupported_tests": 0, "unknown_results": 0,
            "unresolved_applicable_advisories": 0}
        with self.assertRaises(AdvisoryBlocked):
            validate_evaluator_result(result, dataset_hashes={"a" * 64}, inventory={("openssl", "1", "amd64")},
                                      accepted_evaluator_sha256="b" * 64)

    def test_complete_evaluator_result_covers_inventory_and_advisories(self):
        result = {"evaluator_sha256": "b" * 64, "dataset_sha256s": ["a" * 64],
            "evaluated_inventory": [{"package": "openssl", "version": "1", "architecture": "amd64", "status": "not_affected"}],
            "incomplete_definitions": 0, "unsupported_tests": 0, "unknown_results": 0,
            "unresolved_applicable_advisories": 0,
            "advisory_records": [{"advisory_id": "USN-1", "package": "openssl", "actual_version": "1",
                "fixed_version": "1", "ubuntu_status": "fixed", "kms_operation_applicability": "not_applicable",
                "evidence": "matched exact package", "disposition": "RESOLVED_NOT_APPLICABLE"}]}
        self.assertEqual(validate_evaluator_result(result, dataset_hashes={"a" * 64},
            inventory={("openssl", "1", "amd64")}, accepted_evaluator_sha256="b" * 64), "PASS")

    def test_missing_independent_root_authority_blocks_verifier(self):
        self.assertEqual(verifier_gate(package_authenticity="PASS", runtime_closure="PASS",
            advisory_clearance="PASS", independent_trust_anchor="NOT_ESTABLISHED"), "BLOCKED")

    def test_all_required_verifier_gates_pass(self):
        self.assertEqual(verifier_gate(package_authenticity="PASS", runtime_closure="PASS",
            advisory_clearance="PASS", independent_trust_anchor="PASS"), "PASS")

    def test_bad_gpgv_signature_blocks_even_with_pinned_signatures(self):
        fprs = ("A" * 40, "B" * 40)
        output = (f"[GNUPG:] VALIDSIG {'C' * 40} 2026-01-01 1 0 4 0 1 8 01 {fprs[0]}\n"
                  f"[GNUPG:] VALIDSIG {fprs[1]} 2026-01-01 1 0 4 0 22 8 01 {fprs[1]}\n"
                  f"[GNUPG:] BADSIG {'D' * 16} Invalid signature\n")
        with self.assertRaises(EvidenceBlocked):
            validate_gpgv_status(output, 1, fprs)

    def test_debian_stable_without_valid_until_uses_finite_max_age(self):
        self.assertEqual(DEBIAN_TRIXIE_MAX_AGE_HOURS, 720)


if __name__ == "__main__":
    unittest.main()
