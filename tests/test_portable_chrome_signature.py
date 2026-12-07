"""Authenticode preflight regression: native module selection and fail-closed results."""
import os
from pathlib import Path
import subprocess
import unittest
from unittest import mock

from installers import install, safe_files


class ChromeSignatureTests(unittest.TestCase):
    def test_child_ignores_inherited_core_module_path(self):
        chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        with mock.patch.dict(os.environ, {"PSModulePath": "incompatible"}, clear=False):
            with mock.patch.object(install.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
                install.check_google_authenticode(chrome)
            self.assertEqual(os.environ["PSModulePath"], "incompatible")
        args, kwargs = run.call_args
        self.assertEqual(Path(args[0][0]).name, "powershell.exe")
        self.assertFalse(any(k.casefold() == "psmodulepath" for k in kwargs["env"]))
        self.assertEqual(kwargs["env"]["BLAZAR_SIGNATURE_EXE"], chrome)
        self.assertNotIn(chrome, args[0][4])
        self.assertIn("$PSHOME", args[0][4])
        self.assertIn("Microsoft.PowerShell.Security\\Get-AuthenticodeSignature", args[0][4])
        self.assertIn("'Valid'", args[0][4])
        self.assertIn("Google LLC", args[0][4])

    def test_all_signature_failures_remain_denied(self):
        for code in (1, 21, 22, 23, 255):
            with self.subTest(code=code), mock.patch.object(install.subprocess, "run",
                    return_value=mock.Mock(returncode=code)):
                with self.assertRaises(safe_files.InstallError) as error:
                    install.check_google_authenticode("fixture.exe")
                self.assertEqual(error.exception.code, "CHROME_SIGNATURE_UNVERIFIED")
        for exc in (FileNotFoundError(), subprocess.TimeoutExpired("powershell.exe", 30)):
            with mock.patch.object(install.subprocess, "run", side_effect=exc):
                with self.assertRaises(safe_files.InstallError):
                    install.check_google_authenticode("fixture.exe")
