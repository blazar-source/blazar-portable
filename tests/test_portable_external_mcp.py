import asyncio
import json
from pathlib import Path
import socket
import sys
import unittest

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool
import uvicorn

from portable.external_mcp import (
    ExternalSession, credential_headers, endpoint_url, local_session,
    public_tool_name, remote_session,
)


def tool(name):
    return Tool(name=name, description="Fixture", inputSchema={"type":"object"})


class FakeSession:
    def __init__(self, pages):
        self.pages = iter(pages)
        self.calls = []
        self.failure = None

    async def list_tools(self, cursor=None):
        return next(self.pages)

    async def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        if self.failure:
            raise self.failure
        return CallToolResult(content=[TextContent(type="text",text="rejected")],isError=True)


class ValidationTests(unittest.TestCase):
    def test_endpoints(self):
        for url in ("https://example.com/mcp","http://127.0.0.1:8000/mcp","http://[::1]:8000/mcp"):
            self.assertEqual(endpoint_url(url),url)
        for url in ("http://example.com/mcp","file:///tmp/x","https://a:b@host/mcp",
                    "https://host/mcp?token=secret","https://host/mcp#fragment",
                    "https://host:99999/mcp","https://host:0/mcp","https://host/\r\n"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                endpoint_url(url)

    def test_names(self):
        self.assertEqual(public_tool_name("tripo","tripo_list_model_assets"),"ext_tripo__tripo_list_model_assets")
        long = "x"*200
        self.assertLessEqual(len(public_tool_name("a"*24,long)),64)
        self.assertNotEqual(public_tool_name("one",long),public_tool_name("two",long))
        self.assertNotEqual(public_tool_name("one","hash_"+"a"*28),"ext_one__hash_"+"a"*28)
        with self.assertRaises(ValueError):
            public_tool_name("BAD","x")

    def test_credentials(self):
        self.assertEqual(credential_headers({"Authorization":"Bearer fixture","X-API-Key":"test"}),
                         {"authorization":"Bearer fixture","x-api-key":"test"})
        for headers in ({"Host":"x"},{"Mcp-Session-Id":"x"},{"A":"x\r\nb"},
                        {"X-Api-Key":"x","x-api-key":"y"}):
            with self.assertRaises(ValueError):
                credential_headers(headers)


class SessionTests(unittest.IsolatedAsyncioTestCase):
    async def test_pagination_passthrough(self):
        f=FakeSession([ListToolsResult(tools=[tool("one")],nextCursor="next"),
                       ListToolsResult(tools=[tool("two")])])
        s=ExternalSession("sample",f)
        snapshot=await s.refresh()
        self.assertEqual(set(snapshot),{"ext_sample__one","ext_sample__two"})
        snapshot["ext_sample__one"].name="tamper"
        result=await s.call("ext_sample__one",{"nested":{"value":3}})
        self.assertTrue(result.isError)
        self.assertEqual(f.calls,[("one",{"nested":{"value":3}})])
        with self.assertRaises(ValueError):
            await s.call("unpublished",{})
        self.assertEqual(len(f.calls),1)

    async def test_catalog_failure_atomic(self):
        f=FakeSession([ListToolsResult(tools=[tool("old")]),
                       ListToolsResult(tools=[tool("new")],nextCursor="a"),
                       ListToolsResult(tools=[],nextCursor="a")])
        s=ExternalSession("sample",f)
        await s.refresh()
        with self.assertRaises(ValueError):
            await s.refresh()
        self.assertEqual(set(s.catalog),{"ext_sample__old"})

    async def test_duplicate_rejected(self):
        s=ExternalSession("sample",FakeSession([ListToolsResult(tools=[tool("same"),tool("same")])]))
        with self.assertRaises(ValueError):
            await s.refresh()
        self.assertEqual(s.catalog,{})

    async def test_uncertain_write_not_replayed(self):
        f=FakeSession([ListToolsResult(tools=[tool("write")])])
        s=ExternalSession("sample",f)
        await s.refresh()
        f.failure=TimeoutError("unknown result")
        with self.assertRaises(TimeoutError):
            await s.call("ext_sample__write",{"idempotency_key":"original"})
        self.assertEqual(len(f.calls),1)

    async def test_real_stdio_protocol(self):
        script="""
from mcp.server.fastmcp import FastMCP
m=FastMCP('stdio-fixture',log_level='ERROR')
@m.tool()
def echo(value: str) -> dict:
    return {'echo':value}
m.run()
"""
        async with local_session("stdio",Path(sys.executable),["-c",script],timeout=10) as s:
            self.assertIn("ext_stdio__echo",await s.refresh())
            result=await s.call("ext_stdio__echo",{"value":"stdio-pass"})
            self.assertFalse(result.isError)
            self.assertEqual(result.structuredContent if result.structuredContent is not None else json.loads(result.content[0].text),{"echo":"stdio-pass"})

    async def test_real_http_protocol_with_bearer(self):
        app=FastMCP("http-fixture",json_response=True,stateless_http=True,log_level="ERROR")

        @app.tool()
        def echo(value: str) -> dict:
            return {"echo":value}

        inner=app.streamable_http_app()
        requests=[]
        async def gate(scope,receive,send):
            if scope["type"]=="http":
                headers=dict(scope["headers"])
                requests.append(headers.get(b"authorization"))
                if headers.get(b"authorization")!=b"Bearer fixture-only":
                    await send({"type":"http.response.start","status":401,"headers":[]})
                    await send({"type":"http.response.body","body":b""})
                    return
            await inner(scope,receive,send)

        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            sock.listen()
            port=sock.getsockname()[1]
            server=uvicorn.Server(uvicorn.Config(gate,log_level="critical",lifespan="on",
                timeout_graceful_shutdown=2))
            task=asyncio.create_task(server.serve(sockets=[sock]))
            try:
                for _ in range(100):
                    if server.started:
                        break
                    if task.done():
                        self.fail("HTTP fixture stopped")
                    await asyncio.sleep(.025)
                self.assertTrue(server.started)
                async with remote_session("http",f"http://127.0.0.1:{port}/mcp",
                                          headers={"Authorization":"Bearer fixture-only"},timeout=10) as s:
                    self.assertIn("ext_http__echo",await s.refresh())
                    result=await s.call("ext_http__echo",{"value":"http-pass"})
                    self.assertFalse(result.isError)
                    self.assertEqual(result.structuredContent if result.structuredContent is not None else json.loads(result.content[0].text),{"echo":"http-pass"})
                self.assertGreaterEqual(len(requests),3)
                self.assertTrue(all(x==b"Bearer fixture-only" for x in requests))
            finally:
                server.should_exit=True
                await asyncio.wait_for(task,timeout=10)
