import importlib.util
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("test_4d", ROOT / "scripts/test-4d.py")
TEST_4D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TEST_4D)


class HostComponentLayoutTests(unittest.TestCase):
    def make_contents_component(self, root):
        installed = root / "Components/hash.4dbase"
        contents = installed / "Contents"
        (contents / "Resources/bin/macOS").mkdir(parents=True)
        (contents / "Libraries").mkdir()
        (contents / "hash.4DZ").write_bytes(b"compiled-component")
        (contents / "Resources/bin/macOS/hash").write_bytes(b"native-helper")
        (contents / "Libraries/lib4d-arm64.dylib").write_bytes(b"runtime-library")
        return installed

    def test_contents_runtime_view_preserves_exact_bytes_and_removes_duplicate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            installed = self.make_contents_component(root)
            contents = installed / "Contents"
            archived = {
                path.relative_to(contents).as_posix(): path.read_bytes()
                for path in contents.rglob("*") if path.is_file()
            }
            layout, compiled = TEST_4D.prepare_host_component(installed)
            self.assertTrue(layout)
            self.assertFalse(installed.exists())
            self.assertEqual(compiled, root / "Components/hash.4DZ")
            self.assertEqual(compiled.read_bytes(), archived["hash.4DZ"])
            for relative in ("Resources/bin/macOS/hash", "Libraries/lib4d-arm64.dylib"):
                self.assertEqual((root / "Components" / relative).read_bytes(), archived[relative])

    def test_legacy_component_is_left_in_place(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            installed = root / "Components/hash.4dbase"
            (installed / "Resources/bin/macOS").mkdir(parents=True)
            (installed / "hash.4DZ").write_bytes(b"compiled-component")
            layout, compiled = TEST_4D.prepare_host_component(installed)
            self.assertFalse(layout)
            self.assertEqual(compiled, installed / "hash.4DZ")
            self.assertTrue(installed.is_dir())

    def test_runtime_view_rejects_changed_or_missing_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            destination = root / "destination"
            source.mkdir()
            destination.mkdir()
            (source / "payload").write_bytes(b"expected")
            (destination / "payload").write_bytes(b"changed")
            with self.assertRaisesRegex(RuntimeError, "bytes differ"):
                TEST_4D.assert_same_tree(source, destination)
            (destination / "payload").write_bytes(b"expected")
            (destination / "extra").write_bytes(b"unexpected")
            with self.assertRaisesRegex(RuntimeError, "inventory differs"):
                TEST_4D.assert_same_tree(source, destination)

    def test_contents_layout_requires_runtime_libraries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            installed = self.make_contents_component(root)
            (installed / "Contents/Libraries/lib4d-arm64.dylib").unlink()
            (installed / "Contents/Libraries").rmdir()
            with self.assertRaisesRegex(RuntimeError, "requires hash.4DZ, Resources and Libraries"):
                TEST_4D.prepare_host_component(installed)


if __name__ == "__main__":
    unittest.main()
