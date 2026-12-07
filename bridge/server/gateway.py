"""Loopback Streamable HTTP entry point with per-client revocable access.

Run behind an existing HTTPS reverse proxy for remote clients. This is not an
OAuth authorization server and deliberately advertises no fictitious issuer.
Clients that cannot send a configured Bearer header need an external, approved
OAuth transport; do not expose the tools without authentication.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import stat
import sys
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.transport_security import TransportSecuritySettings


def _public_authority(public_url: str) -> str | None:
    """Independently validate runtime input, including standard HTTPS port.

    Setup also canonicalizes this value, but the gateway can be started without
    setup. Keep the runtime boundary strict rather than trusting its caller.
    """
    if not isinstance(public_url, str) or len(public_url) > 2048:
        raise ValueError("public URL must be an HTTPS MCP URL")
    if any(ord(char) < 32 or ord(char) == 127 for char in public_url):
        raise ValueError("public URL contains control characters")
    public_url = public_url.strip()
    if not public_url:
        return None
    try:
        public_url.encode("ascii")
        value = urlsplit(public_url)
        host = (value.hostname or "").lower()
        port = 443 if value.port is None else value.port
    except (ValueError, UnicodeError):
        raise ValueError("public URL has an invalid host or port") from None
    if (value.scheme != "https" or not host or value.username is not None
            or value.password is not None or value.query or value.fragment
            or value.path != "/mcp" or port != 443):
        raise ValueError("public URL must be https://your-domain[:443]/mcp without credentials/query")
    authority = f"[{host}]" if ":" in host else host
    if value.netloc.lower() not in {authority, authority + ":443"}:
        raise ValueError("public URL must use no port or explicit :443")
    if (host.endswith(".") or "\\" in public_url or re.search(r"\s", public_url)
            or host.endswith((".local", ".localhost", ".internal", ".lan"))):
        raise ValueError("public URL must use a public host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if (re.fullmatch(r"[0-9.]+", host) or "." not in host
                or not re.fullmatch(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host)
                or any(not part or len(part) > 63 or part.startswith("-") or part.endswith("-") for part in host.split("."))):
            raise ValueError("public URL has an invalid domain") from None
    else:
        if not address.is_global:
            raise ValueError("public URL must not use a private or special IP")
    return authority


class CanonicalEndpointHeaders:
    """Normalize only equivalent spellings of the configured public endpoint.

    The MCP SDK matches Host/Origin literally. DNS names are case-insensitive
    and an explicit HTTPS :443 is equivalent to an omitted port. Do not accept
    another port, suffix, wildcard, forwarded host, or multiple header values.
    The SDK's DNS-rebinding protection still checks every normalized request.
    """
    def __init__(self, app, authority: str | None):
        self.app, self.authority = app, authority

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = scope.get("headers", [])
        hosts = [value for key, value in headers if key.lower() == b"host"]
        origins = [value for key, value in headers if key.lower() == b"origin"]
        if len(hosts) != 1 or len(origins) > 1:
            body = b'{"error":"invalid_host_or_origin"}'
            await send({"type": "http.response.start", "status": 421 if len(hosts) != 1 else 403,
                        "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store")]})
            await send({"type": "http.response.body", "body": body})
            return
        if self.authority:
            host = self.authority.encode("ascii")
            origin = b"https://" + host
            normalized = []
            for key, value in headers:
                if key.lower() == b"host" and value.lower() in {host, host + b":443"}:
                    value = host
                elif key.lower() == b"origin" and value.lower() in {origin, origin + b":443"}:
                    value = origin
                normalized.append((key, value))
            scope = dict(scope)
            scope["headers"] = normalized
        await self.app(scope, receive, send)


def load_clients(path: Path) -> list[dict]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("access registry missing or symlink")
    if path.stat().st_size > 65536:
        raise ValueError("access registry too large")
    if os.name != "nt" and path.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("access registry must not be group/world writable")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("clients"), list):
        raise ValueError("invalid access registry")
    if len(data["clients"]) > 100:
        raise ValueError("too many clients")
    seen = set()
    seen_hashes = set()
    for item in data["clients"]:
        if not isinstance(item, dict) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", item.get("id", "")):
            raise ValueError("invalid client id")
        if item["id"] in seen or item.get("role") not in ("viewer", "operator"):
            raise ValueError("duplicate client or invalid role")
        if not re.fullmatch(r"[0-9a-f]{64}", item.get("token_sha256", "")) or type(item.get("enabled")) is not bool:
            raise ValueError("invalid client credential")
        if item["token_sha256"] in seen_hashes:
            raise ValueError("a credential must belong to exactly one client, including revoked clients")
        seen.add(item["id"])
        seen_hashes.add(item["token_sha256"])
    return data["clients"]


class BearerGate:
    def __init__(self, app, clients_file: Path):
        self.app, self.clients_file = app, clients_file

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = scope.get("headers", [])
        auth_values = [v for k, v in headers if k.lower() == b"authorization"]
        principal = None
        if len(auth_values) == 1:
            raw = auth_values[0]
            if raw.startswith(b"Bearer ") and 32 <= len(raw) <= 520:
                digest = hashlib.sha256(raw[7:]).hexdigest()
                try:
                    for record in load_clients(self.clients_file):
                        match = hmac.compare_digest(digest, record["token_sha256"])
                        if match and record["enabled"]:
                            principal = {"id": record["id"], "role": record["role"]}
                except (ValueError, TypeError, OSError):
                    principal = None  # Invalid/missing registry denies all calls.
        if principal is None:
            body = b'{"error":"authentication_required"}'
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"www-authenticate", b'Bearer realm="BLAZAR"'),
                                    (b"cache-control", b"no-store")]})
            await send({"type": "http.response.body", "body": body})
            return
        scope = dict(scope)
        scope["blazar.principal"] = principal
        await self.app(scope, receive, send)


def create_app(clients_file: Path, public_url: str = "", *, core=None):
    if core is None:
        import server as core
    load_clients(clients_file)  # Fail at startup, not open without auth.
    hosts = ["127.0.0.1:*", "localhost:*"]
    origins = ["http://127.0.0.1:*", "http://localhost:*"]
    authority = _public_authority(public_url)
    if authority:
        # Exact Host, never wildcard external origins or forwarded host trust.
        hosts.append(authority)
        origins.append(f"https://{authority}")
    mcp = core.server
    mcp.http_required = True
    mcp.audit_path = core.BASE / "data" / "access-audit.jsonl"
    mcp.settings.stateless_http = True
    mcp.settings.json_response = True
    mcp.settings.max_request_body_size = 1_048_576
    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)
    return BearerGate(CanonicalEndpointHeaders(mcp.streamable_http_app(), authority), clients_file)


def main():
    parser = argparse.ArgumentParser(description="BLAZAR authenticated MCP HTTP gateway (loopback only)")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--clients-file", type=Path)
    parser.add_argument("--public-url", default="")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be 1024..65535")
    import server as core
    clients_file = args.clients_file or core.BASE / "secrets" / "clients.json"
    try:
        app = create_app(clients_file, args.public_url, core=core)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    import uvicorn
    # proxy headers are not accepted from arbitrary peers, and auth headers
    # never appear in our logs. Reverse proxy must preserve the approved Host.
    uvicorn.run(app, host="127.0.0.1", port=args.port,
                log_level="warning", access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
