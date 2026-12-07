"""Public package policy tests; synthetic files only, no registry/network."""
from pathlib import Path
import tempfile
import unittest
from tools.public_windows_payload import filter_binaries, system_runtime
from tools.build_pilot_zip import validate_bundle_root

class PublicWindowsPayloadTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.py=self.root/"python"
        self.os=self.root/"windows"
        self.py.mkdir()
        self.os.mkdir()
    def test_windows_10_11_uses_os_ucrt(self):
        for name in ("ucrtbase.dll","API-MS-WIN-CRT-RUNTIME-L1-1-0.dll","ext-ms-win-x.dll"):
            self.assertTrue(system_runtime(name))
            self.assertEqual(filter_binaries([(name,str(self.os/name),"BINARY")],self.py,self.os),[])
    def test_original_cpython_runtime_only(self):
        n="vcruntime140.dll"
        p=self.py/n
        p.write_bytes(b"fixture")
        src=self.root/n
        src.write_bytes(b"fixture")
        self.assertEqual(filter_binaries([(n,str(src),"BINARY")],self.py,self.os),[(n,str(p.resolve()),"BINARY")])
        src.write_bytes(b"other")
        with self.assertRaises(RuntimeError):
            filter_binaries([(n,str(src),"BINARY")],self.py,self.os)
    def test_mfc_and_unknown_system_dll_rejected(self):
        for name in ("mfc140u.dll","pythonwin\\win32ui.pyd","foreign.dll"):
            with self.assertRaises(RuntimeError):
                filter_binaries([(name,str(self.os/"fixture.dll"),"BINARY")],self.py,self.os)
    def test_public_terms_gate_precedes_install(self):
        s=(Path(__file__).resolve().parents[1]/"packaging/windows/portable-installer.nsi").read_text(encoding="utf-8")
        self.assertIn("MUI_PAGE_LICENSE",s)
        self.assertIn('/ACCEPTTERMS=',s)
        self.assertIn('SetErrorLevel 12',s)
        self.assertLess(s.index('public_terms_required:'),s.index('Section "BLAZAR Portable Core'))
        self.assertIn("SetCompressor /SOLID zlib",s)
    def test_public_root_requires_notice_files(self):
        with self.assertRaises(ValueError):
            validate_bundle_root(self.root,"Windows",public_windows=True)
