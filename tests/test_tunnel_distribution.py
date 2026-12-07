"""Release closure: self-healing must survive installation, not just Git checkout."""
from __future__ import annotations

from pathlib import Path
import unittest

from installers.install import (AGENT_REQUIRED, SERVER_REQUIRED, COMMON_REQUIRED,
                                selected_files, InstallError)


ROOT = Path(__file__).resolve().parents[1]
AGENT_TUNNEL = {
    "agents/windows/tunnel_runtime.py", "agents/windows/tunnel_process.py",
    "agents/windows/tunnel_policy.py", "tools/blazar-tunnel.ps1",
    "installers/install-tunnel.ps1", "installers/tunnel-task-watchdog.ps1",
    "templates/tunnel-profile.example.json", "docs/TUNNEL_RECOVERY.md",
    "docs/TUNNEL_TASKS.md",
}
SERVER_TUNNEL = {
    "installers/tunnel_server.py", "installers/install-tunnel-server.py",
    "templates/tunnel-server.example.json", "docs/TUNNEL_SERVER.md",
}


class TunnelDistributionTests(unittest.TestCase):
    def entries(self, component):
        names = COMMON_REQUIRED | (AGENT_REQUIRED if component == "agent" else SERVER_REQUIRED)
        names |= {"requirements-windows.txt" if component == "agent" else "requirements-server.txt"}
        return [(name, "0" * 64) for name in sorted(names)]

    def test_installed_components_retain_the_complete_tunnel_payload(self):
        for component, expected in (("agent", AGENT_TUNNEL), ("server", SERVER_TUNNEL)):
            with self.subTest(component=component):
                installed = dict(selected_files(self.entries(component), component))
                self.assertTrue(expected <= installed.keys())
                for name in expected:
                    path = ROOT / name
                    self.assertTrue(path.is_file(), name)
                    self.assertFalse(path.is_symlink(), name)
                    self.assertGreater(path.stat().st_size, 0, name)

    def test_incomplete_runtime_or_watchdog_cannot_be_accepted_as_a_release(self):
        for component, expected in (("agent", AGENT_TUNNEL), ("server", SERVER_TUNNEL)):
            entries = self.entries(component)
            for omitted in expected:
                with self.subTest(component=component, omitted=omitted):
                    with self.assertRaises(InstallError):
                        selected_files([item for item in entries if item[0] != omitted], component)

    def test_unrelated_owner_tool_is_not_installed_with_agent(self):
        entries = self.entries("agent") + [("tools/owner-maintenance.py", "1" * 64)]
        installed = dict(selected_files(entries, "agent"))
        self.assertIn("tools/blazar-tunnel.ps1", installed)
        self.assertNotIn("tools/owner-maintenance.py", installed)


if __name__ == "__main__":
    unittest.main()
