"""Bounded archive extraction and pinned dependency checks."""
import io
import tarfile
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from portable import browser_deps as deps

def archive(entries):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w:gz") as t:
        for name,data,kind in entries:
            info=tarfile.TarInfo(name)
            info.type=kind
            if kind==tarfile.REGTYPE:
                info.size=len(data)
                t.addfile(info,io.BytesIO(data))
            else:
                info.linkname="outside"
                t.addfile(info)
    return stream.getvalue()

class BrowserDepsTests(unittest.TestCase):
    def test_regular_package_file(self):
        self.assertEqual(list(deps.archive_files(archive([("package/lib/index.js",b"ok",tarfile.REGTYPE)]))),
                         [("lib/index.js",b"ok")])

    def test_unsafe_paths_denied(self):
        for name in ("../escape","package/../escape","/package/a","package/C:/a","package/a\\b","package/CON.txt","package/a."):
            with self.subTest(name=name),self.assertRaises(ValueError):
                list(deps.archive_files(archive([(name,b"x",tarfile.REGTYPE)])))

    def test_symlink_hardlink_denied(self):
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE):
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                list(deps.archive_files(archive([("package/link",b"",kind)])))

    def test_casefold_collision_denied(self):
        with self.assertRaises(ValueError):
            list(deps.archive_files(archive([("package/A",b"a",tarfile.REGTYPE),("package/a",b"b",tarfile.REGTYPE)])))

    def test_bounds(self):
        with patch.object(deps,"FILE_LIMIT",2):
            with self.assertRaises(ValueError):
                list(deps.archive_files(archive([("package/a",b"abc",tarfile.REGTYPE)])))

    def test_wrong_node_or_archive_hash_denied(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"wrong.bin"
            path.write_bytes(b"wrong")
            for check in (deps.verified_node,deps.verified_archive):
                with self.assertRaises(ValueError):check(path)

if __name__=="__main__":unittest.main()
