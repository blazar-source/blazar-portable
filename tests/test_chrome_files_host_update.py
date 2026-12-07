"""Host cutover publication and rollback on synthetic local files."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from tools import update_chrome_files_host as u

class HostUpdate(unittest.TestCase):
    @unittest.skipUnless(__import__("os").name=="nt","Windows token check")
    def test_elevated_owner_refused_before_mutation(self):
        import ctypes
        with patch.object(ctypes.windll.shell32,"IsUserAnAdmin",return_value=1):
            with self.assertRaisesRegex(ValueError,"NOT as Administrator"):
                u.require_ordinary_user()
        with patch.object(ctypes.windll.shell32,"IsUserAnAdmin",return_value=0):
            u.require_ordinary_user()

    def test_exact_replacement_and_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            paths={n:root/n for n in ("one","two","three")}
            before={n:("old-"+n).encode() for n in paths}
            after={n:("new-"+n).encode() for n in paths}
            for n,p in paths.items():p.write_bytes(before[n])
            u.transact(paths,before,after,tuple(paths))
            self.assertEqual({n:p.read_bytes() for n,p in paths.items()},after)
            u.transact(paths,after,before,tuple(paths))
            self.assertEqual({n:p.read_bytes() for n,p in paths.items()},before)
            with self.assertRaises(ValueError):u.replace_bytes(paths["one"],b"wrong",b"new")
            self.assertEqual(paths["one"].read_bytes(),before["one"])

    def test_failure_on_second_file_restores_first(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);paths={n:root/n for n in ("one","two")}
            before={"one":b"old1","two":b"old2"};after={"one":b"new1","two":b"new2"}
            for n,p in paths.items():p.write_bytes(before[n])
            real=u.replace_bytes
            def inject(path,old,new):
                if path==paths["two"] and new==after["two"]:raise OSError("injected failure")
                return real(path,old,new)
            with patch.object(u,"replace_bytes",side_effect=inject):
                with self.assertRaises(OSError):u.transact(paths,before,after,tuple(paths))
            self.assertEqual({n:p.read_bytes() for n,p in paths.items()},before)

    @unittest.skipUnless(__import__("os").name=="nt","Windows file sharing")
    def test_locked_destination_original_preserved(self):
        from installers.safe_files import _windows_file_fd
        import os
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"target"
            from installers.safe_files import private_new_file
            private_new_file(p,b"original")
            fd=_windows_file_fd(p,False)
            try:
                with self.assertRaises(OSError):u.replace_bytes(p,b"original",b"new")
            finally:os.close(fd)
            self.assertEqual(p.read_bytes(),b"original")

if __name__=="__main__":unittest.main()
