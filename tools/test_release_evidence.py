import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from release_evidence import generate, parse_requirements


COMMIT = "a" * 40


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.requirements = self.root / "requirements.txt"
        self.requirements.write_text(
            "# locked\nFlask==3.1.3\nrequests==2.34.2\n",
            encoding="utf-8",
        )
        self.artifact = self.root / "source.tar.gz"
        self.artifact.write_bytes(b"xgtx-source")

    def tearDown(self):
        self.temp.cleanup()

    def test_generates_spdx_evidence_and_checksums(self):
        output = self.root / "output"
        evidence = generate(self.requirements, [self.artifact], output, COMMIT)

        self.assertEqual(evidence["commit"], COMMIT)
        sbom = json.loads((output / "sbom.spdx.json").read_text(encoding="utf-8"))
        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
        self.assertIn(f"/sbom/{COMMIT}/", sbom["documentNamespace"])
        self.assertEqual(
            {(package["name"], package["versionInfo"]) for package in sbom["packages"]},
            {("Flask", "3.1.3"), ("requests", "2.34.2")},
        )
        checksums = (output / "SHA256SUMS").read_text(encoding="utf-8")
        expected = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.assertEqual((output / "source.tar.gz").read_bytes(), self.artifact.read_bytes())
        self.assertIn(f"{expected}  source.tar.gz", checksums)
        self.assertIn("requirements.lock.txt", checksums)
        self.assertIn("sbom.spdx.json", checksums)
        self.assertIn("release-evidence.json", checksums)

    def test_rejects_unlocked_requirement(self):
        self.requirements.write_text("Flask>=3\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            parse_requirements(self.requirements)

    def test_rejects_duplicate_normalized_package_name(self):
        self.requirements.write_text(
            "Example_Package==1.0\nexample-package==2.0\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "duplicate normalized package"):
            parse_requirements(self.requirements)

    def test_rejects_duplicate_evidence_filename(self):
        duplicate = self.root / "requirements.lock.txt"
        duplicate.write_text("collision", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate evidence filename"):
            generate(self.requirements, [duplicate], self.root / "out", COMMIT)

    def test_rejects_generated_filename_collisions(self):
        for name in ("release-evidence.json", "SHA256SUMS", "sbom.spdx.json"):
            collision = self.root / name
            collision.write_text("collision", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate evidence filename"):
                generate(self.requirements, [collision], self.root / f"out-{name}", COMMIT)

    def test_rejects_short_commit_and_missing_artifact(self):
        with self.assertRaises(ValueError):
            generate(self.requirements, [], self.root / "out", "abc")
        with self.assertRaises(ValueError):
            generate(
                self.requirements,
                [self.root / "missing"],
                self.root / "out",
                COMMIT,
            )


if __name__ == "__main__":
    unittest.main()
