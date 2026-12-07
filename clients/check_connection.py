#!/usr/bin/env python3
"""Read-only MCP protocol smoke, with secret-free JSON output.

This is not a provider-account, model-behaviour or image-rendering acceptance test.
No tool other than bridge_status can be invoked by this program.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


# Match the bundle's pinned mcp==1.29.0 supported protocol versions.
PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}
PROPOSED_PROTOCOL = "2025-11-25"
MAX_BODY = 1_048_576
MAX_TOOLS = 500


class SmokeError(Exception):
    """A fixed, safe error code; never includes credentials or remote payloads."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes


def validate_url(url: str, allow_loopback_test: bool = False) -> str:
    if not url or len(url) > 2048 or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise SmokeError("INVALID_URL")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise SmokeError("INVALID_URL") from exc
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise SmokeError("URL_MUST_NOT_CONTAIN_CREDENTIALS_QUERY_OR_FRAGMENT")
    host = parts.hostname
    if not host or (port is not None and not 1 <= port <= 65535):
        raise SmokeError("INVALID_URL")
    if "%" in host or "\\" in url:
        raise SmokeError("INVALID_URL")
    if host == "example.com" or host.endswith(".example.com"):
        raise SmokeError("REPLACE_EXAMPLE_ENDPOINT")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    loopback_literal = bool(address and address.is_loopback)
    if allow_loopback_test:
        if not loopback_literal or parts.scheme not in {"http", "https"}:
            raise SmokeError("LOOPBACK_TEST_REQUIRES_LITERAL_LOOPBACK_ADDRESS")
    elif parts.scheme != "https":
        raise SmokeError("PUBLIC_ENDPOINT_REQUIRES_HTTPS")
    elif address is not None and not address.is_global:
        raise SmokeError("PUBLIC_ENDPOINT_REQUIRED")
    if not allow_loopback_test:
        try:
            answers = socket.getaddrinfo(host, port or 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SmokeError("DNS_LOOKUP_FAILED") from exc
        if not answers or any(not ipaddress.ip_address(a[4][0]).is_global for a in answers):
            raise SmokeError("PUBLIC_ENDPOINT_REQUIRED")
    return url


def token_from_environment(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name):
        raise SmokeError("INVALID_TOKEN_ENV_NAME")
    token = os.environ.get(name, "")
    if not 16 <= len(token) <= 8192 or any(ch.isspace() or ord(ch) < 32 for ch in token):
        raise SmokeError("TOKEN_ENV_MISSING_OR_INVALID")
    return token


class Client:
    def __init__(self, url: str, token: str, timeout: int = 15, *, loopback: bool = False):
        self.url = url
        self.token = token
        self.timeout = timeout
        self.protocol = PROPOSED_PROTOCOL
        self.session: str | None = None
        handlers: list[Any] = [NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())]
        if loopback:
            # Explicit local test must not send a token to an inherited HTTP proxy.
            handlers.insert(0, urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, message: dict, *, authenticated: bool = True) -> Response:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if authenticated:
            headers["Authorization"] = "Bearer " + self.token
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        headers["MCP-Protocol-Version"] = self.protocol
        request = urllib.request.Request(self.url, data=json.dumps(message).encode("utf-8"), headers=headers, method="POST")
        try:
            response = self.opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            response = exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise SmokeError("TRANSPORT_OR_TLS_FAILED") from exc
        with response:
            body = response.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise SmokeError("RESPONSE_TOO_LARGE")
            return Response(response.status, {k.lower(): v for k, v in response.headers.items()}, body)

    @staticmethod
    def payload(response: Response, expected_id: int) -> dict:
        if response.status != 200:
            if response.status in {301, 302, 303, 307, 308}:
                raise SmokeError("REDIRECT_REFUSED")
            if response.status in {401, 403}:
                raise SmokeError("AUTHENTICATION_REJECTED")
            raise SmokeError("UNEXPECTED_HTTP_STATUS")
        ctype = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        try:
            if ctype == "application/json":
                payload = json.loads(response.body)
            elif ctype == "text/event-stream":
                # Finite SSE response is accepted. Persistent streams time out safely.
                matches = []
                for block in response.body.decode("utf-8").replace("\r\n", "\n").split("\n\n"):
                    value = "\n".join(line[5:].lstrip(" ") for line in block.splitlines() if line.startswith("data:"))
                    if value:
                        item = json.loads(value)
                        if isinstance(item, dict) and item.get("id") == expected_id:
                            matches.append(item)
                if len(matches) != 1:
                    raise SmokeError("MCP_RESPONSE_ID_MISMATCH")
                payload = matches[0]
            else:
                raise SmokeError("UNSUPPORTED_CONTENT_TYPE")
        except (ValueError, UnicodeDecodeError) as exc:
            raise SmokeError("INVALID_JSON_RESPONSE") from exc
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0" or payload.get("id") != expected_id:
            raise SmokeError("MCP_RESPONSE_ID_MISMATCH")
        if "error" in payload:
            raise SmokeError("MCP_RETURNED_ERROR")
        result = payload.get("result")
        if not isinstance(result, dict):
            raise SmokeError("INVALID_MCP_RESULT")
        return result


def check_connection(client: Client) -> dict:
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": PROPOSED_PROTOCOL, "capabilities": {},
        "clientInfo": {"name": "blazar-readonly-smoke", "version": "0.1.0"},
    }}
    negative = client.request(initialize, authenticated=False)
    if negative.status not in {401, 403}:
        raise SmokeError("UNAUTHENTICATED_REQUEST_NOT_REJECTED")
    response = client.request(initialize)
    init = client.payload(response, 1)
    protocol = init.get("protocolVersion")
    if protocol not in PROTOCOLS:
        raise SmokeError("UNSUPPORTED_NEGOTIATED_PROTOCOL")
    client.protocol = protocol
    session = response.headers.get("mcp-session-id")
    if session is not None:
        if not re.fullmatch(r"[\x21-\x7e]{1,256}", session):
            raise SmokeError("INVALID_SESSION_HEADER")
        client.session = session
    initialized = client.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
    if initialized.status not in {200, 202, 204}:
        raise SmokeError("INITIALIZED_NOTIFICATION_REJECTED")
    names: list[str] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    for page in range(10):
        mid = 10 + page
        request = {"jsonrpc": "2.0", "id": mid, "method": "tools/list", "params": {}}
        if cursor:
            request["params"]["cursor"] = cursor
        tools_result = client.payload(client.request(request), mid)
        listed = tools_result.get("tools")
        if not isinstance(listed, list):
            raise SmokeError("INVALID_TOOLS_LIST")
        for tool in listed:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                raise SmokeError("INVALID_TOOLS_LIST")
            names.append(tool["name"])
        if len(names) > MAX_TOOLS:
            raise SmokeError("TOO_MANY_TOOLS")
        cursor = tools_result.get("nextCursor")
        if cursor is None:
            break
        if not isinstance(cursor, str) or not cursor or cursor in seen_cursors or len(cursor) > 2048:
            raise SmokeError("INVALID_TOOLS_CURSOR")
        seen_cursors.add(cursor)
    else:
        raise SmokeError("TOO_MANY_TOOL_PAGES")
    if "bridge_status" not in names:
        raise SmokeError("BRIDGE_STATUS_NOT_EXPOSED")
    result = client.payload(client.request({"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {
        "name": "bridge_status", "arguments": {},
    }}), 100)
    if result.get("isError"):
        raise SmokeError("BRIDGE_STATUS_TOOL_ERROR")
    envelope = result.get("structuredContent")
    if not isinstance(envelope, dict) or "ok" not in envelope:
        envelope = None
        content = result.get("content", [])
        if not isinstance(content, list):
            raise SmokeError("INVALID_BRIDGE_STATUS")
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                try:
                    candidate = json.loads(item.get("text", ""))
                except (ValueError, TypeError):
                    continue
                if isinstance(candidate, dict) and "ok" in candidate:
                    envelope = candidate
                    break
    if not isinstance(envelope, dict) or envelope.get("ok") is not True or envelope.get("tool") != "bridge_status":
        raise SmokeError("INVALID_BRIDGE_STATUS")
    version = envelope.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z.+_-]{1,40}", version):
        raise SmokeError("INVALID_BRIDGE_VERSION")
    return {
        "ok": True, "scope": "protocol-readonly-smoke", "protocol": protocol,
        "unauthenticated_rejected": True, "tool_count": len(names),
        "bridge_status_called": True, "bridge_version": version,
        "provider_account_verified": False, "write_tools_called": False,
        "image_rendering_verified": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Your own public HTTPS MCP endpoint; never include credentials in URL")
    parser.add_argument("--token-env", default="BLAZAR_MCP_TOKEN", help="Environment variable NAME, not its value")
    parser.add_argument("--timeout", type=int, default=15, choices=range(1, 31), metavar="1..30")
    parser.add_argument("--allow-loopback-test", action="store_true", help="Explicit local test only: literal loopback address, HTTP permitted")
    args = parser.parse_args(argv)
    try:
        url = validate_url(args.url, args.allow_loopback_test)
        token = token_from_environment(args.token_env)
        result = check_connection(Client(url, token, args.timeout, loopback=args.allow_loopback_test))
    except SmokeError as exc:
        print(json.dumps({"ok": False, "error": str(exc), "scope": "protocol-readonly-smoke"}))
        return 1
    except Exception:
        # Exception text may include remote payloads/URLs. Do not print it.
        print(json.dumps({"ok": False, "error": "LOCAL_CHECK_FAILED", "scope": "protocol-readonly-smoke"}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
