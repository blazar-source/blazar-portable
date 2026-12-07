"""Exercise actual Agent diagnostic functions without importing its live runtime.

The native test launches one short-lived PowerShell child and checks its own
window visibility. It reads no other windows, processes, profiles or secrets.
"""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock


SOURCE = Path(__file__).resolve().parents[1] / "agents/windows/agent.py"


def load_diagnostics(platform, runner):
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    ps_json = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "ps_json")
    handler = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Handler")
    toolchain = next(n for n in handler.body if isinstance(n, ast.FunctionDef) and n.name == "toolchain")
    namespace = {"os": SimpleNamespace(name=platform), "json": json, "sys": sys,
                 "subprocess": SimpleNamespace(run=runner, SubprocessError=subprocess.SubprocessError),
                 "now": lambda: "fixture", "PTY": None, "VERSION": "fixture"}
    exec(compile(ast.Module(body=[ps_json, toolchain], type_ignores=[]), str(SOURCE), "exec"), namespace)
    return namespace


class DiagnosticProcessPolicyTests(unittest.TestCase):
    def test_windows_status_child_is_hidden_and_json_survives(self):
        run = Mock(return_value=SimpleNamespace(stdout=b'{"alive":true}', stderr=b''))
        api = load_diagnostics("nt", run)
        self.assertEqual(api["ps_json"]("Write-Output fixture"), {"alive": True})
        argv, = run.call_args.args
        self.assertEqual(argv[:4], ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"])
        self.assertEqual(run.call_args.kwargs["creationflags"], 0x08000000)
        self.assertTrue(run.call_args.kwargs["capture_output"])
        self.assertEqual(run.call_args.kwargs["timeout"], 30)

    def test_windows_toolchain_children_are_hidden(self):
        run = Mock(return_value=SimpleNamespace(stdout=b'fixture 1.0\n', stderr=b''))
        answer = load_diagnostics("nt", run)["toolchain"](None)
        self.assertTrue(answer["ok"])
        self.assertEqual(answer["tools"]["powershell"], "fixture 1.0")
        self.assertEqual(run.call_count, 10)
        self.assertTrue(all(c.kwargs["creationflags"] == 0x08000000 for c in run.call_args_list))

    def test_other_platform_uses_no_windows_flags(self):
        run = Mock(return_value=SimpleNamespace(stdout=b'{}', stderr=b''))
        api = load_diagnostics("posix", run)
        api["ps_json"]("fixture")
        api["toolchain"](None)
        self.assertTrue(all(c.kwargs["creationflags"] == 0 for c in run.call_args_list))

    def test_bad_status_json_remains_an_explicit_error(self):
        run = Mock(return_value=SimpleNamespace(stdout=b'not json', stderr=b''))
        self.assertIn("error", load_diagnostics("nt", run)["ps_json"]("fixture"))

    @unittest.skipUnless(os.name == "nt", "requires native Windows PowerShell/window API")
    def test_native_status_child_does_not_create_a_visible_console(self):
        script = r'''Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class BlazarDiagnosticWindow {
 [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr handle);
}
'@;
$h=[BlazarDiagnosticWindow]::GetConsoleWindow();
[pscustomobject]@{visible=($h -ne [IntPtr]::Zero -and [BlazarDiagnosticWindow]::IsWindowVisible($h));marker='BLAZAR_DIAGNOSTIC_OK'}|ConvertTo-Json -Compress'''
        result = load_diagnostics("nt", subprocess.run)["ps_json"](script)
        self.assertEqual(result, {"visible": False, "marker": "BLAZAR_DIAGNOSTIC_OK"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
