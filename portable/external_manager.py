"""Owner-local external MCP manager and published catalog.

No provider account or credential is accessible through management MCP tools.
Only a locally published catalog is exposed to already authenticated operators.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
import json
import hashlib
import os
import secrets
from pathlib import Path
import re
import shutil
from urllib.parse import urlsplit, urlunsplit

import httpx
from jsonschema import Draft202012Validator
from referencing import Registry as SchemaRegistry
from mcp.shared.auth import OAuthMetadata, ProtectedResourceMetadata
from mcp.types import Tool, CallToolResult, TextContent

from installers.safe_files import (
    absolute_path, json_bytes, no_links,
    private_new_file, private_staging, read_regular, InstallError,
)
from .external_connections import NativeVault, Registry, VaultError, save_static
from .external_mcp import endpoint_url, public_tool_name
from .external_stdio import DEFAULT_CALL_TIMEOUT, PersistentStdioClient
from .external_oauth import OAuthManager, OAuthError, _same_origin, _url
from .settings import read
from .external_skill import SkillBundle
from .external_lock import external_lock

CATALOG_LIMIT = 4 * 1024 * 1024


def root_path(config: Path) -> Path:
    config = absolute_path(config.absolute())
    return config.with_name(config.name + ".external")


def open_manager(config: Path, *, create=False):
    config = absolute_path(config.absolute())
    read(config)
    root = root_path(config)
    no_links(root)
    if create and not root.exists():
        with external_lock(root.with_suffix(".external-init.lock")):
            if not root.exists():
                stage = private_staging(root.parent, ".external-new-")
                try:
                    stage.rename(root)
                finally:
                    if stage.exists():
                        shutil.rmtree(stage)
    if not root.is_dir():
        return None
    return Manager(Registry(root / "connections.json"), NativeVault(root))


def _well_known(url, name):
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "/.well-known/" + name + p.path.rstrip("/"), "", ""))


async def discover_offer(endpoint: str):
    """Unauthenticated metadata only. The owner approves the returned issuer."""
    endpoint = endpoint_url(endpoint)
    async with httpx.AsyncClient(follow_redirects=False,timeout=12) as http:
        r = await http.get(endpoint)
        challenge = r.headers.get("www-authenticate","")
        match = re.search(r'resource_metadata="([^"]+)"',challenge,re.I)
        candidates = ([match.group(1)] if match else []) + [
            _well_known(endpoint,"oauth-protected-resource"),
            _well_known(endpoint_url(str(httpx.URL(endpoint).copy_with(path="/"))),"oauth-protected-resource")]
        prm = None
        for candidate in dict.fromkeys(candidates):
            url = _same_origin(candidate,endpoint)
            response = await http.get(url)
            if response.status_code == 200 and len(response.content) <= 262144:
                try:
                    prm = ProtectedResourceMetadata.model_validate(response.json())
                    if _url(prm.resource) != _url(endpoint):
                        raise OAuthError("OAUTH_RESOURCE_ISSUER_MISMATCH")
                    resource_metadata = url
                    break
                except OAuthError:
                    raise
                except Exception:
                    continue
            if response.status_code == 429 or response.status_code >= 500:
                raise OAuthError(f"OAUTH_HTTP_{response.status_code}")
        if prm is None:
            raise OAuthError("OAUTH_RESOURCE_METADATA_NOT_FOUND")
        issuer = endpoint_url(str(prm.authorization_servers[0]))
        authorization_metadata = _well_known(issuer,"oauth-authorization-server")
        response = await http.get(authorization_metadata)
        if response.status_code != 200 or len(response.content)>262144:
            raise OAuthError(f"OAUTH_METADATA_HTTP_{response.status_code}")
        try:
            meta = OAuthMetadata.model_validate(response.json())
            if _url(meta.issuer)!=_url(issuer) or "S256" not in (meta.code_challenge_methods_supported or []):
                raise ValueError()
            for u in (meta.authorization_endpoint,meta.token_endpoint,meta.registration_endpoint,meta.revocation_endpoint):
                if u is not None:
                    _same_origin(u,issuer)
        except Exception:
            raise OAuthError("OAUTH_METADATA_NOT_APPROVED") from None
        scopes = list(prm.scopes_supported or [])
        if meta.scopes_supported is not None:
            scopes = [s for s in scopes if s in meta.scopes_supported]
            for s in ("openid","offline_access","offline"):
                if s in meta.scopes_supported and s not in scopes:
                    scopes.append(s)
        return {"issuer":issuer,"resource_metadata":resource_metadata,
                "authorization_metadata":authorization_metadata,"scopes":scopes,
                "dcr_advertised":bool(meta.registration_endpoint)}


class Manager:
    def __init__(self,registry,vault):
        self.registry=registry
        self.vault=vault
        self.oauth=OAuthManager(registry,vault)
        # STDIO children are long-lived: one pooled session per connection.
        # HTTP connections keep a fresh session per call (no pooling).
        self._stdio_clients: dict[str,object] = {}
        self._stdio_locks: dict[str,asyncio.Lock] = {}
        self._stdio_closing: list[object] = []
        self._stdio_loop = None

    def _catalog_binding(self,c):
        binding=self.registry.binding(c)
        if c.transport=="stdio":
            return hashlib.sha256(json_bytes([binding,c.files])).hexdigest()
        return binding

    def _catalog_path(self,c):
        return self.registry.path.with_name("catalog-"+c.id+".json")

    def snapshot(self,c):
        path=self._catalog_path(c)
        no_links(path)
        if not path.exists():
            return {}
        data=json.loads(read_regular(path,limit=CATALOG_LIMIT,private=True))
        if data.get("version")!=1 or data.get("binding")!=self._catalog_binding(c) or not isinstance(data.get("tools"),list):
            raise ValueError("Invalid external catalog")
        result={}
        for record in data["tools"]:
            tool=Tool.model_validate(record)
            name=public_tool_name(c.alias,tool.name)
            if name in result:
                raise ValueError("Duplicate external tool")
            result[name]=tool
        return result

    def _publish(self,c,tools):
        path=self._catalog_path(c)
        value={"version":1,"binding":self._catalog_binding(c),
               "tools":[t.model_dump(mode="json",by_alias=True,exclude_none=True) for t in tools.values()]}
        data=json_bytes(value)
        if len(data)>CATALOG_LIMIT:
            raise ValueError("External tool catalog too large")
        if path.exists():
            read_regular(path,limit=CATALOG_LIMIT,private=True)
            temp=path.with_name("."+path.name+"-"+secrets.token_hex(12)+".tmp")
            private_new_file(temp,data)
            try:
                os.replace(temp,path)
            finally:
                if temp.exists(): temp.unlink()
        else:
            private_new_file(path,data)

    async def refresh(self,identity):
        # The OAuthManager holds the per-connection lease across discovery
        # and atomic publishing. A failed refresh keeps the previous catalog.
        c=self.registry.get(identity)
        async with self.oauth.session(identity) as session:
            if self.registry.get(identity)!=c:
                raise ValueError("Connection changed")
            tools=await session.refresh()
            self._publish(c,tools)
            return len(tools)

    def list_published(self):
        result={}
        for c in self.registry.list():
            if not c.enabled:
                continue
            try:
                tools=self.snapshot(c)
            except (ValueError,OSError,InstallError):
                continue
            for name,t in tools.items():
                if name in result:
                    raise ValueError("External tool collision")
                result[name]=(c,t)
        return result

    async def call(self,name,args,*,receipt=None):
        await self._reap_stdio_sessions()
        try:
            published=self.list_published()
        except Exception:
            return error_result("EXTERNAL_CATALOG_UNAVAILABLE")
        if name not in published:
            return error_result("EXTERNAL_TOOL_NOT_PUBLISHED")
        c,tool=published[name]
        try:
            if c.transport=="stdio":
                return await self._call_stdio(c,tool,name,args,receipt)
            async with self.oauth.session(c.id) as session:
                if self.registry.get(c.id)!=c:
                    return error_result("EXTERNAL_CONNECTION_CHANGED")
                live=await session.refresh()
                current=live.get(name)
                # Refuse stale schemas until the owner refreshes the catalog.
                if current is None or current.model_dump()!=tool.model_dump():
                    return error_result("EXTERNAL_CATALOG_CHANGED_REFRESH_REQUIRED")
                if not Draft202012Validator(tool.inputSchema,registry=SchemaRegistry()).is_valid(args):
                    return error_result("EXTERNAL_TOOL_ARGUMENTS_INVALID")
                if receipt is not None:
                    receipt.before_dispatch(c,tool,self._catalog_binding(c))
                result=await session.call(name,args)
                if receipt is not None:
                    receipt.response(result)
                return result
        except OAuthError as e:
            return error_result(str(e))
        except InstallError as e:
            if e.code=="LOCKED":
                return error_result("EXTERNAL_CONNECTION_BUSY")
            if e.code=="EXTERNAL_LEGACY_LOCK":
                return error_result("EXTERNAL_LEGACY_LOCK")
            return error_result("EXTERNAL_CALL_FAILED_OR_UNCERTAIN")
        except Exception:
            # Never include raw provider errors, signed URLs or secrets in a
            # local exception. An uncertain upstream call must not be replayed.
            return error_result("EXTERNAL_CALL_FAILED_OR_UNCERTAIN")

    def _stdio_lock(self,identity):
        loop=asyncio.get_running_loop()
        if self._stdio_loop is not loop:
            # A Manager reused from a different event loop cannot share locks.
            self._stdio_loop=loop
            self._stdio_locks.clear()
        lock=self._stdio_locks.get(identity)
        if lock is None:
            lock=asyncio.Lock()
            self._stdio_locks[identity]=lock
        return lock

    async def _call_stdio(self,c,tool,name,args,receipt):
        # One in-process call at a time per connection, so concurrent tool
        # invocations wait for the pool instead of racing the lease.
        async with self._stdio_lock(c.id):
            with self.registry.lease(c.id):
                current=self.registry.get(c.id)
                if current!=c or not current.enabled:
                    await self._close_stdio(c.id)
                    return error_result("EXTERNAL_CONNECTION_CHANGED")
                from .external_local import environment,verify_launch
                try:
                    program,argv,cwd=verify_launch(current)
                    env=environment(self.registry,current,self.vault)
                except Exception:
                    # The launch identity may now differ from any live child.
                    await self._close_stdio(c.id)
                    raise
                client=await self._stdio_client_for(current,program,argv,cwd,env)
                # The catalog is listed on every call, so an upstream schema
                # change cannot reach a stale published tool.
                live=await client.refresh()
                live_tool=live.get(name)
                if live_tool is None or live_tool.model_dump()!=tool.model_dump():
                    return error_result("EXTERNAL_CATALOG_CHANGED_REFRESH_REQUIRED")
                if not Draft202012Validator(tool.inputSchema,registry=SchemaRegistry()).is_valid(args):
                    return error_result("EXTERNAL_TOOL_ARGUMENTS_INVALID")
                if receipt is not None:
                    receipt.before_dispatch(c,tool,self._catalog_binding(c))
                result=await client.call_tool(tool.name,args)
                if receipt is not None:
                    receipt.response(result)
                return result

    async def _stdio_client_for(self,connection,program,argv,cwd,env):
        client=self._stdio_clients.get(connection.id)
        if client is not None and (client.closed or client.connection!=connection
                                   or client.environment!=dict(env)):
            self._stdio_clients.pop(connection.id,None)
            await self._close_client(client)
            client=None
        if client is None:
            client=PersistentStdioClient(connection.alias,program,argv,
                                         env=env,cwd=cwd,timeout=DEFAULT_CALL_TIMEOUT)
            client.connection=connection
            client.environment=dict(env)
            self._stdio_clients[connection.id]=client
        return client

    async def _close_client(self,client):
        try:
            loop=asyncio.get_running_loop()
        except RuntimeError:
            loop=None
        if loop is not None and client.loop is loop:
            await client.aclose()
        else:
            client.request_close()

    async def _close_stdio(self,identity):
        client=self._stdio_clients.pop(identity,None)
        if client is not None:
            await self._close_client(client)

    async def _reap_stdio_sessions(self):
        # A disabled, changed or removed connection must lose its child on the
        # next manager call; an idle pool is never trusted across a change.
        for identity,client in list(self._stdio_clients.items()):
            try:
                current=self.registry.get(identity)
                stale=current!=client.connection or not current.enabled
            except Exception:
                stale=True
            if stale:
                await self._close_stdio(identity)

    def close_stdio(self,identity):
        """Close a pooled STDIO session from synchronous owner code."""
        client=self._stdio_clients.pop(identity,None)
        if client is not None:
            self._stdio_closing.append(client)
            client.request_close()

    async def close_all(self):
        clients=list(self._stdio_clients.values())+list(self._stdio_closing)
        self._stdio_clients.clear()
        self._stdio_closing.clear()
        self._stdio_locks.clear()
        self._stdio_loop=None
        for client in clients:
            await self._close_client(client)


    def _skill_path(self,c):
        return self.registry.path.with_name("skill-"+c.id+".json")

    def attach_skill(self,identity,path):
        with self.registry.lease(identity):
            c=self.registry.get(identity)
            root=absolute_path(path)
            bundle=SkillBundle.load(root)
            value={"version":1,"binding":self.registry.binding(c),"root":str(root),
                   "manifest":bundle.manifest()}
            target=self._skill_path(c)
            raw=json_bytes(value)
            if len(raw)>CATALOG_LIMIT:
                raise ValueError("Skill manifest too large")
            if target.exists():
                read_regular(target,limit=CATALOG_LIMIT,private=True)
                temp=target.with_name("."+target.name+"-"+secrets.token_hex(12)+".tmp")
                private_new_file(temp,raw)
                try: os.replace(temp,target)
                finally:
                    if temp.exists(): temp.unlink()
            else:
                private_new_file(target,raw)
            return len(bundle.files)

    def skill_record(self,c):
        target=self._skill_path(c)
        no_links(target)
        if not target.exists():
            return None
        record=json.loads(read_regular(target,limit=CATALOG_LIMIT,private=True))
        if record.get("version")!=1 or record.get("binding")!=self.registry.binding(c):
            raise ValueError("Skill enrollment mismatch")
        if not isinstance(record.get("manifest"),dict):
            raise ValueError("Invalid skill manifest")
        return record

    def skill_list(self):
        packages=[]
        for c in self.registry.list():
            if not c.enabled: continue
            try:
                record=self.skill_record(c)
                if record: packages.append({"alias":c.alias,"files":record["manifest"]})
            except Exception:
                continue
        return packages

    def skill_read(self,alias,file):
        import base64
        c=next((x for x in self.registry.list() if x.alias==alias and x.enabled),None)
        if c is None:
            raise ValueError("Skill not enabled")
        with self.registry.lease(c.id):
            if self.registry.get(c.id)!=c:
                raise ValueError("Connection changed")
            record=self.skill_record(c)
            if not record or file not in record["manifest"]:
                raise ValueError("File not in approved skill")
            bundle=SkillBundle.load(Path(record["root"]))
            if bundle.manifest()!=record["manifest"]:
                raise ValueError("Skill updated; owner must attach current version")
            data=bundle.read(file)
            try:
                return {"alias":alias,"file":file,"encoding":"utf-8","content":data.decode("utf-8")}
            except UnicodeDecodeError:
                return {"alias":alias,"file":file,"encoding":"base64",
                        "content":base64.b64encode(data).decode("ascii")}

    def status(self):
        rows=[]
        for c in self.registry.list():
            row=asdict(c)
            try:
                tools=self.snapshot(c)
                row["tools"]=[{"name":k,"upstream_name":v.name} for k,v in tools.items()]
            except (ValueError,OSError,InstallError):
                row.update(tools=[],catalog_error=True)
            try:
                if c.transport=="stdio":
                    from .external_local import environment,verify_launch
                    row["launch_verified"]=False
                    try:
                        verify_launch(c)
                        row["launch_verified"]=True
                    except Exception:
                        pass
                    try:
                        environment(self.registry,c,self.vault)
                        row["authorization"]={"token_present":True}
                    except VaultError:
                        row["authorization"]={"token_present":False}
                elif c.auth=="oauth":
                    row["authorization"]=self.oauth.status(c.id)
                else:
                    row["authorization"]={"token_present": c.auth=="none" or bool(self.vault.load(self.registry.binding(c)))}
            except (VaultError,OAuthError,ValueError):
                row["authorization"]={"unavailable":True}
            try:
                skill=self.skill_record(c)
                row["skill_files"]=len(skill["manifest"]) if skill else 0
            except Exception:
                row["skill_error"]=True
            rows.append(row)
        return rows

    def remove(self,identity):
        c=self.registry.get(identity)
        try:
            self.registry.remove(identity,self.vault)
        finally:
            # The enrollment may be gone or disabled; never keep its child.
            self.close_stdio(identity)
        # Exact owner records keyed by immutable UUID; no recursive removal.
        for path in (self._catalog_path(c),self._skill_path(c)):
            if path.exists():
                try:
                    read_regular(path,limit=CATALOG_LIMIT,private=True)
                    path.unlink()
                except Exception:
                    pass  # An orphan is inert, not an active connection.


def error_result(code):
    return CallToolResult(content=[TextContent(type="text",text=code)],isError=True)
