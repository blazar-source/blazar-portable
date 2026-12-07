import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from mcp.types import Tool
from portable.external_manager import open_manager
from portable.external_preflight import inspect
from portable.settings import write, DEFAULTS
from portable.launcher import client_launch


class PreflightTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_stdio_published_catalog_without_upstream_call(self):
        with tempfile.TemporaryDirectory() as name:
            config=Path(name).resolve()/"settings.json"
            write(config,DEFAULTS)
            launch=client_launch()
            self.assertEqual(await inspect(DEFAULTS,config,launch),
                             {"state":"NOT_CONFIGURED","count":0})
            m=open_manager(config,create=True)
            c=m.registry.add(alias="fixture",endpoint="https://example.invalid/mcp",auth="none")
            self.assertEqual(await inspect(DEFAULTS,config,launch),
                             {"state":"NO_PUBLISHED_TOOLS","count":0})
            tool=Tool(name="read",description="Fixture",
                      inputSchema={"type":"object","properties":{}})
            m._publish(c,{"ext_fixture__read":tool})
            with patch.dict(os.environ,{},clear=False):
                os.environ.pop("BLAZAR_STDIO_ROLE",None)
                self.assertEqual(await inspect(DEFAULTS,config,launch),
                                 {"state":"PASS","count":4})
                bad={**launch,"command":str(config.parent/"nonexistent")}
                self.assertEqual((await inspect(DEFAULTS,config,bad))["state"],"LOCAL_PROBE_FAILED")
            m.registry.set_enabled(c.id,False)
            self.assertEqual((await inspect(DEFAULTS,config,launch))["state"],"NO_PUBLISHED_TOOLS")
