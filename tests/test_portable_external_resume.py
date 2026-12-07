import hashlib
from pathlib import Path
import tempfile
import unittest

from portable.settings import write, DEFAULTS
from portable.wizard import WizardService
from portable.tunnel_lifecycle import profile_directory, _ensure_root, _write


class ResumeTests(unittest.TestCase):
    def test_existing_install_resumes_without_write_and_id_from_owned_receipt(self):
        with tempfile.TemporaryDirectory() as name:
            config=Path(name).resolve()/"settings.json"
            service=WizardService(config)
            self.assertIsNone(service.state()["existing_install"])
            write(config,DEFAULTS)
            original=config.read_bytes()
            state=service.state()
            self.assertTrue(state["existing_install"]["installed"])
            self.assertTrue(state["existing_install"]["unchanged"])
            self.assertIsNone(state["saved_tunnel_id"])
            self.assertEqual(config.read_bytes(),original)
            root=profile_directory(config).parent
            _ensure_root(root)
            tid="tunnel_0123456789abcdef0123456789abcdef"
            _write(root,"profile.json",{"binding":{"config":str(config.absolute()),"tunnel_id":tid}})
            state=service.state()
            self.assertEqual(state["saved_tunnel_id"],tid)
            self.assertEqual(config.read_bytes(),original)
            # Unrelated/corrupt receipts never get surfaced.
            _write(root,"profile.json",{"binding":{"config":"unrelated","tunnel_id":tid}})
            self.assertIsNone(service.state()["saved_tunnel_id"])
