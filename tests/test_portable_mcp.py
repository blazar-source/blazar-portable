"""Real local MCP SDK stdio E2E; not a web model acceptance."""

import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from portable.settings import DEFAULTS, write


async def _check(config_file: Path, expected: set[str]):
    params = StdioServerParameters(command=sys.executable,
                                  args=['-m', 'portable', '--config', str(config_file), 'mcp'],
                                  cwd=str(Path(__file__).resolve().parents[1]),
                                  env=dict(os.environ, BLAZAR_STDIO_ROLE='viewer'))
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            listed = {tool.name for tool in (await session.list_tools()).tools}
            assert listed == expected, (listed, expected)
            result = await session.call_tool('portable_status')
            assert not result.isError, result
            assert 'BLAZAR MCP Bridge Portable' in str(result.content), result
            if 'portable_diagnostics' in listed:
                result = await session.call_tool('portable_diagnostics')
                assert not result.isError, result


class PortableMCPTests(unittest.TestCase):
    def test_core_only_and_opt_in_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'settings.json'
            settings = json.loads(json.dumps(DEFAULTS))
            write(path, settings, create_only=True)
            asyncio.run(_check(path, {'portable_status'}))
            settings['enabled_modules'].append('diagnostics')
            write(path, settings)
            asyncio.run(_check(path, {'portable_status','portable_diagnostics'}))


if __name__ == '__main__': unittest.main()
