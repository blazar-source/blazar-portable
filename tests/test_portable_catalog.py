"""Offline module/config tests. No owner files or services are touched."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from portable.catalog import CatalogError, enabled_tools, modules
from portable.settings import DEFAULTS, read, validate, write


class PortableCatalogTests(unittest.TestCase):
    def test_platform_specific_optional_modules(self):
        all_modules = modules()
        self.assertEqual({k for k,v in all_modules.items() if v['state']=='available'}, ({'core','diagnostics','chrome','browser','files-terminal','computer-use','blender','reaper','sfx','mail','linux-agent','gateway'} if os.name=='nt' else {'core','diagnostics','linux-agent','gateway'}))
        self.assertEqual(enabled_tools(DEFAULTS), {'portable_status'})

    def test_unavailable_module_denied(self):
        cfg = json.loads(json.dumps(DEFAULTS))
        cfg['enabled_modules'] = ['core','telegram']
        with self.assertRaises(CatalogError): validate(cfg)

    def test_core_cannot_be_absent(self):
        cfg = json.loads(json.dumps(DEFAULTS))
        cfg['enabled_modules'] = ['diagnostics']
        with self.assertRaises(ValueError): validate(cfg)

    def test_settings_roundtrip_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)/'config'/'settings.json'
            write(target, DEFAULTS, create_only=True)
            self.assertEqual(read(target), DEFAULTS)
            with self.assertRaises(ValueError): write(target, DEFAULTS, create_only=True)
            link = Path(tmp)/'link.json'
            try: link.symlink_to(target)
            except (OSError, NotImplementedError): return
            with self.assertRaises(ValueError): read(link)
            with self.assertRaises(ValueError): write(link, DEFAULTS)

    def test_enable_changes_exact_catalog(self):
        cfg = json.loads(json.dumps(DEFAULTS))
        cfg['enabled_modules'].append('diagnostics')
        self.assertEqual(enabled_tools(cfg), {'portable_status','portable_diagnostics'})


if __name__ == '__main__': unittest.main()
