from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from portable import computer_use_setup as cu
from portable.external_ui import dispatch

class ComputerUsePreparationTests(unittest.TestCase):
    def test_pinned_payload(self):
        self.assertTrue(cu.check_payload())

    def test_modified_input_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in cu.FILES:
                (root/name).write_bytes((cu.PAYLOAD/name).read_bytes())
            with patch.object(cu,"PAYLOAD",root):
                self.assertTrue(cu.check_payload())
                (root/"launch.py").write_text("different fixture",encoding="utf-8")
                with self.assertRaisesRegex(ValueError,"PAYLOAD_HASH_MISMATCH"):
                    cu.check_payload()

    def test_owner_explicit_prepare_only(self):
        cfg=Path("fixture.json")
        with patch.object(cu,"prepare",return_value={"alias":"cu"}) as prepare:
            with self.assertRaises(ValueError):
                dispatch(cfg,"prepare-computer-use",{})
            with self.assertRaises(ValueError):
                dispatch(cfg,"prepare-computer-use",{"confirm":"prepare-computer-use","program":"fixture"})
            prepare.assert_not_called()
            self.assertEqual(dispatch(cfg,"prepare-computer-use",{"confirm":"prepare-computer-use"}),
                             {"ok":True,"descriptor":{"alias":"cu"}})
            prepare.assert_called_once_with(cfg)

    def test_unsupported_system_denied(self):
        with patch.object(cu,"supported",return_value=False):
            with self.assertRaisesRegex(ValueError,"WINDOWS_X64_REQUIRED"):
                cu.prepare(Path("fixture.json"))

    def test_public_preset_retains_upstream_control(self):
        import tomllib
        c=tomllib.loads((cu.PAYLOAD/"windows-mcp.toml").read_text(encoding="utf-8"))
        self.assertEqual(c["server"]["transport"],"stdio")
        self.assertTrue(c["control"]["enabled"])
        self.assertGreater(c["control"]["consent_countdown_seconds"],0)
        source=(cu.PAYLOAD/"launch.py").read_text(encoding="utf-8")
        self.assertIn("_interactive_desktop()",source)
        self.assertIn('ANONYMIZED_TELEMETRY',source)
