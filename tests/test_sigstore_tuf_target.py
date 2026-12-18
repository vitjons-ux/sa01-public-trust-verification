import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.sigstore_tuf_target import TargetEvidenceError, inspect_download


class SigstoreTufTargetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.metadata = self.root / "metadata"
        self.download = self.root / "download"
        self.metadata.mkdir()
        self.download.mkdir()
        self.data = b"reviewed public Sigstore KMS key\n"
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.root_doc = {"signed": {"_type": "root", "version": 11, "consistent_snapshot": True}}
        self.target_doc = {
            "signed": {
                "_type": "targets",
                "version": 14,
                "targets": {
                    "artifact.pub": {
                        "length": len(self.data),
                        "hashes": {"sha256": self.digest},
                    }
                },
            }
        }
        self.write_json(self.metadata / "root.json", self.root_doc)
        self.write_json(self.metadata / "targets.json", self.target_doc)
        (self.download / "artifact.pub").write_bytes(self.data)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def write_json(path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_accepts_synthetic_target_bytes_matching_digest_with_consistent_snapshot(self):
        evidence = inspect_download(self.metadata, self.download)
        self.assertEqual(evidence["target_sha256"], self.digest)
        self.assertEqual(evidence["target_length"], len(self.data))
        self.assertEqual(evidence["root_version"], 11)
        self.assertEqual(evidence["target_filename"], "artifact.pub")

    def test_rejects_tampered_target_bytes(self):
        (self.download / "artifact.pub").write_bytes(b"tampered")
        with self.assertRaisesRegex(TargetEvidenceError, "byte length"):
            inspect_download(self.metadata, self.download)

    def test_rejects_wrong_digest_when_byte_length_is_correct(self):
        changed = b"reviewed public Sigstore KMS key!"
        self.assertEqual(len(changed), len(self.data))
        (self.download / "artifact.pub").write_bytes(changed)
        with self.assertRaisesRegex(TargetEvidenceError, "SHA-256 differs"):
            inspect_download(self.metadata, self.download)

    def test_rejects_wrong_recorded_length(self):
        self.target_doc["signed"]["targets"]["artifact.pub"]["length"] += 1
        self.write_json(self.metadata / "targets.json", self.target_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "byte length differs"):
            inspect_download(self.metadata, self.download)

    def test_rejects_missing_target(self):
        (self.download / "artifact.pub").unlink()
        with self.assertRaisesRegex(TargetEvidenceError, "download is missing"):
            inspect_download(self.metadata, self.download)

    def test_rejects_target_absent_from_metadata(self):
        self.target_doc["signed"]["targets"] = {"other.pub": self.target_doc["signed"]["targets"]["artifact.pub"]}
        self.write_json(self.metadata / "targets.json", self.target_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "artifact.pub is absent"):
            inspect_download(self.metadata, self.download)

    def test_rejects_target_stored_under_an_unexpected_local_name(self):
        (self.download / "artifact.pub").rename(self.download / f"{self.digest}.artifact.pub")
        with self.assertRaisesRegex(TargetEvidenceError, "download is missing"):
            inspect_download(self.metadata, self.download)

    def test_rejects_symlinked_target_escaping_download_directory(self):
        outside = self.root / "outside.pub"
        outside.write_bytes(self.data)
        target = self.download / "artifact.pub"
        target.unlink()
        target.symlink_to(outside)
        with self.assertRaisesRegex(TargetEvidenceError, "not a regular file"):
            inspect_download(self.metadata, self.download)

    def test_rejects_traversal_target_name(self):
        record = self.target_doc["signed"]["targets"]["artifact.pub"]
        self.target_doc["signed"]["targets"] = {"../../artifact.pub": record}
        self.write_json(self.metadata / "targets.json", self.target_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "artifact.pub is absent"):
            inspect_download(self.metadata, self.download)

    def test_rejects_duplicate_target_metadata_keys_as_ambiguous(self):
        record = json.dumps(self.target_doc["signed"]["targets"]["artifact.pub"])
        raw = (
            '{"signed":{"_type":"targets","version":14,"targets":{'
            f'"artifact.pub":{record},"artifact.pub":{record}'
            '}}}'
        )
        (self.metadata / "targets.json").write_text(raw, encoding="utf-8")
        with self.assertRaisesRegex(TargetEvidenceError, "duplicate key: artifact.pub"):
            inspect_download(self.metadata, self.download)

    def test_rejects_boolean_length(self):
        self.target_doc["signed"]["targets"]["artifact.pub"]["length"] = True
        self.write_json(self.metadata / "targets.json", self.target_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "length is invalid"):
            inspect_download(self.metadata, self.download)

    def test_rejects_invalid_digest(self):
        self.target_doc["signed"]["targets"]["artifact.pub"]["hashes"]["sha256"] = "A" * 64
        self.write_json(self.metadata / "targets.json", self.target_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "SHA-256 is missing or invalid"):
            inspect_download(self.metadata, self.download)

    def test_rejects_wrong_metadata_role(self):
        self.target_doc["signed"]["_type"] = "snapshot"
        self.write_json(self.metadata / "targets.json", self.target_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "targets metadata has an invalid schema"):
            inspect_download(self.metadata, self.download)

    def test_rejects_boolean_root_version(self):
        self.root_doc["signed"]["version"] = True
        self.write_json(self.metadata / "root.json", self.root_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "root version is invalid"):
            inspect_download(self.metadata, self.download)

    def test_rejects_root_without_consistent_snapshot_policy(self):
        self.root_doc["signed"]["consistent_snapshot"] = False
        self.write_json(self.metadata / "root.json", self.root_doc)
        with self.assertRaisesRegex(TargetEvidenceError, "consistent snapshots"):
            inspect_download(self.metadata, self.download)

    def test_synthetic_unsigned_metadata_does_not_claim_authenticated_trust(self):
        # Fixtures intentionally omit the TUF signatures envelope. This helper
        # checks byte correspondence only and must leave root authority open.
        from scripts.sigstore_tuf_target import main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["sigstore_tuf_target.py", str(self.metadata), str(self.download)])
        self.assertEqual(result, 0)
        self.assertIn("TUF_TARGET_BYTES_MATCH_REFRESHED_METADATA=YES", output.getvalue())
        self.assertIn("TUF_INITIAL_ROOT_AUTHORITY=NOT_ESTABLISHED", output.getvalue())
        self.assertNotIn("TUF_INITIAL_ROOT_AUTHORITY=ESTABLISHED", output.getvalue())


if __name__ == "__main__":
    unittest.main()
