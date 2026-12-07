from pathlib import Path
import tempfile
import unittest

from installers.safe_files import InstallError
from portable.external_skill import SkillBundle


class SkillBundleTests(unittest.TestCase):
    def test_lossless_full_package(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root/"references").mkdir()
            (root/"SKILL.md").write_bytes(b"---\r\nname: test\r\n---\r\n")
            raw = b"# Reference\r\nline 2\r\n"
            (root/"references"/"ref.md").write_bytes(raw)
            (root/"asset.bin").write_bytes(b"\x00\xff")
            bundle = SkillBundle.load(root)
            self.assertEqual(set(bundle.manifest()), {"SKILL.md","references/ref.md","asset.bin"})
            self.assertEqual(bundle.read("references/ref.md"), raw)
            self.assertEqual(bundle.read_text("references/ref.md"),raw.decode())
            self.assertEqual(bundle.read("asset.bin"), b"\x00\xff")
            (root/"references"/"ref.md").write_bytes(b"changed")
            self.assertEqual(bundle.read("references/ref.md"), raw)
            with self.assertRaises(ValueError):
                bundle.read("../secret")
            with self.assertRaises(TypeError):
                bundle.files["other"] = b"x"

    def test_missing_and_size_budget(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            with self.assertRaises(ValueError):
                SkillBundle.load(root)
            (root/"SKILL.md").write_bytes(b"test")
            with self.assertRaises(InstallError):
                SkillBundle.load(root,max_file_bytes=1)
            with self.assertRaises(ValueError):
                SkillBundle.load(root,max_total_bytes=1)

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root/"SKILL.md").write_text("test",encoding="utf-8")
            try:
                (root/"linked").symlink_to(root/"SKILL.md")
            except (OSError,NotImplementedError):
                self.skipTest("Symlinks not available on this host")
            with self.assertRaises(InstallError):
                SkillBundle.load(root)
