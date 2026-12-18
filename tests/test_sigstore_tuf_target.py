import hashlib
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

    def test_accepts_target_matching_refreshed_metadata(self):
        evidence = inspect_download(self.metadata, self.download)
        self.assertEqual(evidence["target_sha256"], self.digest)
        self.assertEqual(evidence["target_length"], len(self.data))
        self.assertEqual(evidence["root_version"], 11)

    def test_rejects_tampered_target_bytes(self):
        (self.download / "artifact.pub").write_bytes(b"tampered")
        with self.assertRaisesRegex(TargetEvidenceError, "byte length"):
            inspect_download(self.metadata, self.download)

    def test_rejects_missing_target(self):
        (self.download / "artifact.pub").unlink()
        with self.assertRaisesRegex(TargetEvidenceError, "download is missing"):
            inspect_download(self.metadata, self.download)

    def test_rejects_target_stored_under_an_unexpected_local_name(self):
        (self.download / "artifact.pub").rename(self.download / f"{self.digest}.artifact.pub")
        with self.assertRaisesRegex(TargetEvidenceError, "download is missing"):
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


if __name__ == "__main__":
    unittest.main()
