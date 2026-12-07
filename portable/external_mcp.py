"""Experimental upstream MCP transport, isolated from production registration.

Owner-enrolled endpoints only. No secret persistence or uncertain-write replay.
The future manager supplies OS-protected credentials and explicit OAuth callbacks.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.auth import OAuthClientProvider, TokenStorage
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientMetadata
from mcp.types import CallToolResult, Tool


def endpoint_url(url: str) -> str:
    if not isinstance(url, str) or not url or any(
        c.isspace() or ord(c) < 32 or c == "\\" for c in url
    ):
        raise ValueError("Invalid MCP endpoint")
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        raise ValueError("Invalid MCP endpoint") from None
    if not p.hostname or p.username is not None or p.password is not None:
        raise ValueError("MCP endpoint must not contain credentials")
    if p.query or p.fragment:
        raise ValueError("Enroll credentials separately from the endpoint")
    if p.scheme != "https" and not (
        p.scheme == "http" and p.hostname in {"127.0.0.1", "::1", "localhost"}
    ):
        raise ValueError("Remote MCP requires HTTPS")
    if port == 0:
        raise ValueError("Invalid MCP endpoint port")
    return url


def public_tool_name(alias: str, name: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,23}", alias) or not name:
        raise ValueError("Invalid alias or upstream tool name")
    prefix = f"ext_{alias}__"
    direct = prefix + name
    if len(direct) <= 64 and re.fullmatch(r"[A-Za-z0-9_-]+", name) and not name.startswith("hash_"):
        return direct
    return prefix + "hash_" + hashlib.sha256(name.encode()).hexdigest()[:28]


def credential_headers(headers: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    reserved = {"host", "content-length", "content-type", "accept", "cookie",
                "connection", "transfer-encoding", "proxy-authorization", "origin"}
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9-]+", key):
            raise ValueError("Invalid credential header name")
        lower = key.lower()
        if lower in reserved or lower.startswith("mcp-") or lower in out:
            raise ValueError("Conflicting credential header")
        if not isinstance(value, str) or not value or any(ord(c) < 32 or ord(c) > 126 for c in value):
            raise ValueError("Invalid credential header value")
        out[lower] = value
    return out


def oauth_provider(url: str, *, metadata: OAuthClientMetadata, storage: TokenStorage,
                   redirect_handler, callback_handler, metadata_url: str | None = None,
                   timeout: float = 300) -> OAuthClientProvider:
    """SDK OAuth; storage must bind owner, resource, client and issuer."""
    return OAuthClientProvider(
        endpoint_url(url), metadata, storage, redirect_handler=redirect_handler,
        callback_handler=callback_handler, timeout=timeout,
        client_metadata_url=metadata_url,
    )


class ExternalSession:
    def __init__(self, alias: str, session: ClientSession):
        public_tool_name(alias, "probe")
        self.alias = alias
        self.session = session
        self._catalog: dict[str, Tool] = {}

    @property
    def catalog(self) -> dict[str, Tool]:
        return {key: value.model_copy(deep=True) for key, value in self._catalog.items()}

    async def refresh(self) -> dict[str, Tool]:
        pending: dict[str, Tool] = {}
        original_names: set[str] = set()
        cursors: set[str] = set()
        cursor = None
        for _ in range(1000):
            page = await self.session.list_tools(cursor=cursor)
            for tool in page.tools:
                public = public_tool_name(self.alias, tool.name)
                if tool.name in original_names or public in pending:
                    raise ValueError("Duplicate upstream tool name")
                original_names.add(tool.name)
                pending[public] = tool.model_copy(deep=True)
            cursor = page.nextCursor
            if cursor is None:
                self._catalog = pending
                return self.catalog
            if cursor in cursors:
                raise ValueError("Upstream catalog pagination cycle")
            cursors.add(cursor)
        raise ValueError("Upstream catalog pagination limit reached")

    async def call(self, public_name: str, arguments: dict[str, Any]) -> CallToolResult:
        """Forward once, preserving structured content, images and isError."""
        if public_name not in self._catalog:
            raise ValueError("Tool not present in the discovered catalog")
        if not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be an object")
        return await self.session.call_tool(self._catalog[public_name].name, arguments)


@asynccontextmanager
async def remote_session(alias: str, url: str, *, headers: dict[str, str] | None = None,
                         auth: httpx.Auth | None = None, timeout: float = 60):
    public_tool_name(alias, "probe")
    url = endpoint_url(url)
    safe_headers = credential_headers(headers)
    if auth is not None and safe_headers:
        raise ValueError("Choose OAuth or static credential headers")
    if not 0 < timeout <= 600:
        raise ValueError("Invalid MCP timeout")
    async with httpx.AsyncClient(
        headers=safe_headers, auth=auth, follow_redirects=False,
        timeout=httpx.Timeout(timeout, read=timeout),
    ) as client:
        async with streamable_http_client(url, http_client=client) as (read, write, _):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=timeout)) as session:
                await session.initialize()
                yield ExternalSession(alias, session)


@asynccontextmanager
async def local_session(alias: str, executable: Path, args: list[str], *,
                        env: dict[str, str] | None = None, cwd: Path | None = None,
                        timeout: float = 60):
    public_tool_name(alias, "probe")
    executable = Path(executable)
    if not executable.is_absolute() or not executable.is_file():
        raise ValueError("An existing absolute executable path is required")
    if cwd is not None and (not Path(cwd).is_absolute() or not Path(cwd).is_dir()):
        raise ValueError("An existing absolute working directory is required")
    if not 0 < timeout <= 600:
        raise ValueError("Invalid MCP timeout")
    params = StdioServerParameters(command=str(executable), args=args, env=env,
                                   cwd=str(cwd) if cwd is not None else None)
    with open(os.devnull, "w", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=timeout)) as session:
                await session.initialize()
                yield ExternalSession(alias, session)
