import importlib.util
import json
import plistlib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "prepare_release", ROOT / "scripts/prepare-release.py")
PREPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREPARE)


class MigrationContractTests(unittest.TestCase):
    def test_plist_is_authoritative_and_synchronized(self):
        info = plistlib.loads((ROOT / "Info.plist").read_bytes())
        version = info["CFBundleShortVersionString"]
        self.assertEqual(info["CFBundleVersion"], version)
        self.assertEqual(json.loads((ROOT / "package.json").read_text())["version"], version)
        self.assertEqual(PREPARE.read_version(ROOT), version)
        self.assertEqual(PREPARE.bump("21.0.0", "patch"), "21.0.1")

    def test_release_has_no_candidate_publish_input(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("default: patch", workflow)
        self.assertNotIn("inputs.publish", workflow)
        self.assertIn("prepare-release.py --increment", workflow)
        self.assertIn("hash.4dbase/Contents/Resources/native-provenance.json",
                      (ROOT / "scripts/verify-release-inputs.py").read_text())


if __name__ == "__main__":
    unittest.main()
