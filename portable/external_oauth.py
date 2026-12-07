"""Owner-initiated OAuth lifecycle for external remote MCP connections.

Uses the pinned SDK's OAuth schemas and PKCE generator. Authorization and
refresh occur before the MCP session, never implicitly during a tool call.
The caller holds a connection lease through the entire upstream session.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import math
import os
import socket
from queue import Queue, Empty
import secrets
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
import webbrowser

import httpx
from mcp.client.auth.oauth2 import PKCEParameters
from mcp.shared.auth import OAuthClientInformationFull, OAuthMetadata, OAuthToken, ProtectedResourceMetadata

from .external_connections import Connection, Registry, SecretBackend, VaultError, static_headers
from .external_mcp import endpoint_url, remote_session


class OAuthError(RuntimeError):
    """Fixed diagnostic codes; do not propagate provider response bodies."""


def _url(value):
    url=httpx.URL(endpoint_url(str(value)))
    # SDK/Pydantic canonicalizes a bare origin to a trailing slash.
    if urlsplit(str(url)).path=="":
        url=url.copy_with(path="/")
    return str(url)


def _origin(value):
    u=httpx.URL(_url(value))
    return (u.scheme,u.host,u.port)


def _same_origin(value, base):
    if _origin(value)!=_origin(base):
        raise OAuthError("OAUTH_ENDPOINT_ORIGIN_NOT_APPROVED")
    return _url(value)


class LoopbackCallback:
    """Single-use callback, bound to loopback with exact state and Host checks."""
    def __init__(self, port: int, state: str, issuer: str | None = None):
        self.state=state
        self.issuer=issuer
        self.results=Queue(maxsize=1)
        self.accepted=False
        self.lock=threading.Lock()
        owner=self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass

            def setup(self):
                super().setup()
                self.connection.settimeout(4)

            def do_GET(self):
                try:
                    parsed=urlsplit(self.path)
                    query=parse_qs(parsed.query,keep_blank_values=True,max_num_fields=16)
                    supplied=query.get("state",[])
                    code=query.get("code",[])
                    error=query.get("error",[])
                    issuer=query.get("iss",[])
                    valid=(len(self.path)<=16384 and
                           self.headers.get_all("Host")==[f"127.0.0.1:{owner.port}"] and
                           parsed.path=="/callback" and not parsed.netloc and not parsed.scheme and
                           (not issuer or len(issuer)==1 and owner.issuer is not None and _url(issuer[0])==_url(owner.issuer)) and
                           len(supplied)==1 and hmac.compare_digest(supplied[0].encode(),owner.state.encode()) and
                           ((len(code)==1 and bool(code[0]) and not error) or
                            (len(error)==1 and bool(error[0]) and not code)))
                except (ValueError,TypeError,OAuthError):
                    valid=False
                with owner.lock:
                    if valid and not owner.accepted:
                        owner.accepted=True
                        owner.results.put_nowait((code[0],None) if code else (None,"OAUTH_DENIED"))
                        status=200
                    else:
                        status=400
                message=(b"Authorization response received. Return to BLAZAR." if status==200
                         else b"Invalid or expired authorization response.")
                self.send_response(status)
                self.send_header("Content-Type","text/plain; charset=utf-8")
                self.send_header("Content-Length",str(len(message)))
                self.send_header("Cache-Control","no-store")
                self.send_header("Referrer-Policy","no-referrer")
                self.end_headers()
                self.wfile.write(message)

        class CallbackServer(ThreadingHTTPServer):
            allow_reuse_address=os.name!="nt"
            allow_reuse_port=False
            def server_bind(self):
                if os.name=="nt":
                    self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
                super().server_bind()
            def handle_error(self,*args):
                pass

        try:
            self.server=CallbackServer(("127.0.0.1",port),Handler)
        except OSError:
            raise OAuthError("OAUTH_CALLBACK_PORT_UNAVAILABLE") from None
        self.port=self.server.server_port
        self.uri=f"http://127.0.0.1:{self.port}/callback"
        self.thread=threading.Thread(target=self.server.serve_forever,
                                     kwargs={"poll_interval":.05},daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self,*args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    async def wait(self, timeout: float, cancel_event=None):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            if cancel_event is not None and cancel_event.is_set():
                raise OAuthError("OAUTH_CANCELLED")
            try:
                code,error=self.results.get_nowait()
                if error:
                    raise OAuthError(error)
                return code
            except Empty:
                await asyncio.sleep(.05)
        raise OAuthError("OAUTH_CALLBACK_TIMEOUT")


class OAuthManager:
    def __init__(self, registry: Registry, vault: SecretBackend):
        self.registry=registry
        self.vault=vault

    def _connection(self,identity,*,require_enabled=True):
        c=self.registry.get(identity)
        if c.auth!="oauth" or require_enabled and not c.enabled:
            raise OAuthError("OAUTH_CONNECTION_DISABLED_OR_INVALID")
        return c

    def _load(self,c):
        record=self.vault.load(self.registry.binding(c))
        if record is None:
            return {"kind":"oauth","client":None,"token":None,"expires_at":None,"pending":None}
        if record.get("kind")!="oauth" or set(record)!={"kind","client","token","expires_at","pending"}:
            raise VaultError("OAuth credential record invalid")
        if record["pending"] not in (None,"registration","authorization_exchange","refresh","revocation") or (record["expires_at"] is not None and (type(record["expires_at"]) not in (int,float) or not math.isfinite(record["expires_at"]))):
            raise VaultError("OAuth credential record invalid")
        return record

    def _save(self,c,record):
        self.vault.save(self.registry.binding(c),record)

    def _client_info(self,c,record):
        try:
            client=OAuthClientInformationFull.model_validate(record["client"])
            if not client.client_id or _url(client.issuer)!=_url(c.issuer):
                raise ValueError()
            if f"http://127.0.0.1:{c.callback_port}/callback" not in [
                    str(u) for u in client.redirect_uris or []]:
                raise ValueError()
            method=client.token_endpoint_auth_method or "none"
            if method not in {"none","client_secret_basic","client_secret_post"}:
                raise ValueError()
            if method!="none" and not client.client_secret:
                raise ValueError()
            if client.client_secret_expires_at and client.client_secret_expires_at<=time.time():
                raise ValueError()
            return client
        except Exception:
            raise OAuthError("OAUTH_CLIENT_ENROLLMENT_REQUIRED") from None

    async def _request_json(self,http,method,url,*,allowed=(200,),**kwargs):
        try:
            response=await http.request(method,url,**kwargs)
        except httpx.HTTPError:
            raise OAuthError("OAUTH_TRANSPORT_UNCERTAIN") from None
        if response.status_code not in allowed:
            raise OAuthError(f"OAUTH_HTTP_{response.status_code}")
        try:
            if len(response.content)>256*1024:
                raise ValueError()
            data=response.json()
            if not isinstance(data,dict):
                raise ValueError()
            return data
        except Exception:
            raise OAuthError("OAUTH_RESPONSE_INVALID") from None

    async def discover(self,c,http):
        # The owner explicitly approves these origins; no credential-bearing
        # redirects and no discovery at arbitrary locations in tool results.
        resource_metadata=_same_origin(c.resource_metadata,c.endpoint)
        authorization_metadata=_same_origin(c.authorization_metadata,c.issuer)
        data=await self._request_json(http,"GET",resource_metadata)
        try:
            prm=ProtectedResourceMetadata.model_validate(data)
            if _url(prm.resource)!=_url(c.endpoint):
                raise ValueError()
            if _url(c.issuer) not in {_url(u) for u in prm.authorization_servers}:
                raise ValueError()
        except Exception:
            raise OAuthError("OAUTH_RESOURCE_ISSUER_MISMATCH") from None
        data=await self._request_json(http,"GET",authorization_metadata)
        try:
            metadata=OAuthMetadata.model_validate(data)
            if _url(metadata.issuer)!=_url(c.issuer):
                raise ValueError()
            if "S256" not in (metadata.code_challenge_methods_supported or []):
                raise ValueError()
            if "code" not in metadata.response_types_supported:
                raise ValueError()
            for u in [metadata.authorization_endpoint,metadata.token_endpoint,
                      metadata.registration_endpoint,metadata.revocation_endpoint]:
                if u is not None:
                    _same_origin(u,c.issuer)
            if metadata.scopes_supported is not None and not set(c.scopes)<=set(metadata.scopes_supported):
                raise ValueError()
        except Exception:
            raise OAuthError("OAUTH_METADATA_NOT_APPROVED") from None
        return metadata

    def enroll_client(self,identity,client_record):
        """For an independently issued owner-approved client, not copied tokens."""
        with self.registry.lease(identity):
            c=self._connection(identity)
            record=self._load(c)
            if record["client"] is not None:
                raise OAuthError("OAUTH_CLIENT_ALREADY_ENROLLED")
            if client_record.get("issuer") is not None and _url(client_record["issuer"])!=_url(c.issuer):
                raise OAuthError("OAUTH_CLIENT_ISSUER_MISMATCH")
            try:
                client=OAuthClientInformationFull.model_validate({**client_record,"issuer":c.issuer})
            except Exception:
                raise OAuthError("OAUTH_CLIENT_ENROLLMENT_INVALID") from None
            record["client"]=client.model_dump(mode="json",exclude_none=True)
            self._client_info(c,record)
            record["pending"]=None
            self._save(c,record)

    async def register(self,identity,*,transport=None):
        """One explicit DCR operation. No automatic registration or retry."""
        with self.registry.lease(identity):
            c=self._connection(identity)
            record=self._load(c)
            if record["client"] is not None or record["pending"]:
                raise OAuthError("OAUTH_REGISTRATION_ALREADY_EXISTS_OR_UNRESOLVED")
            async with httpx.AsyncClient(transport=transport,follow_redirects=False,timeout=20) as http:
                meta=await self.discover(c,http)
                if not meta.registration_endpoint:
                    raise OAuthError("OAUTH_REGISTRATION_NOT_ADVERTISED")
                request={"client_name":"BLAZAR External MCP Manager",
                         "application_type":"native",
                         "redirect_uris":[f"http://127.0.0.1:{c.callback_port}/callback"],
                         "grant_types":["authorization_code","refresh_token"],
                         "response_types":["code"],"token_endpoint_auth_method":"none"}
                if c.scopes:
                    request["scope"]=" ".join(c.scopes)
                record["pending"]="registration"
                self._save(c,record)
                data=await self._request_json(http,"POST",str(meta.registration_endpoint),
                                              json=request,allowed=(200,201))
                try:
                    client=OAuthClientInformationFull.model_validate({**data,"issuer":c.issuer})
                    record["client"]=client.model_dump(mode="json",exclude_none=True)
                    self._client_info(c,record)
                except Exception:
                    raise OAuthError("OAUTH_REGISTRATION_RESPONSE_UNVERIFIED") from None
                record["pending"]=None
                self._save(c,record)

    async def _token_request(self,http,meta,client,form):
        method=client.token_endpoint_auth_method or "none"
        form=dict(form)
        kwargs={}
        if method=="client_secret_basic":
            # RFC 6749: form-encode both values before HTTP Basic.
            from urllib.parse import quote_plus
            kwargs["auth"]=(quote_plus(client.client_id),quote_plus(client.client_secret))
        else:
            form["client_id"]=client.client_id
            if method=="client_secret_post":
                form["client_secret"]=client.client_secret
        data=await self._request_json(http,"POST",str(meta.token_endpoint),data=form,**kwargs)
        try:
            token=OAuthToken.model_validate(data)
            if not token.access_token or token.expires_in is not None and token.expires_in<0:
                raise ValueError()
            return token
        except Exception:
            raise OAuthError("OAUTH_TOKEN_RESPONSE_UNVERIFIED") from None

    def _commit_token(self,c,record,token,*,refresh=False):
        changes={}
        if refresh and not token.refresh_token:
            changes["refresh_token"]=record["token"].get("refresh_token")
        if token.scope is None:
            changes["scope"]=(record["token"].get("scope") if refresh else " ".join(c.scopes) or None)
        if changes:
            token=token.model_copy(update=changes)
        if c.scopes and token.scope and not set(token.scope.split())<=set(c.scopes):
            raise OAuthError("OAUTH_TOKEN_SCOPE_MISMATCH")
        record["token"]=token.model_dump(mode="json",exclude_none=True)
        record["expires_at"]=None if token.expires_in is None else time.time()+token.expires_in
        record["pending"]=None
        self._save(c,record)

    async def authorize(self,identity,*,opener=None,timeout=180,transport=None,cancel_event=None):
        """Explicit local browser authorization. No auto-open on ordinary calls."""
        if not 0<timeout<=600:
            raise ValueError("Invalid OAuth callback timeout")
        with self.registry.lease(identity):
            c=self._connection(identity)
            record=self._load(c)
            client=self._client_info(c,record)
            async with httpx.AsyncClient(transport=transport,follow_redirects=False,timeout=20) as http:
                meta=await self.discover(c,http)
                pkce=PKCEParameters.generate()
                state=secrets.token_urlsafe(32)
                with LoopbackCallback(c.callback_port,state,c.issuer) as callback:
                    params={"response_type":"code","client_id":client.client_id,
                            "redirect_uri":callback.uri,"state":state,
                            "code_challenge":pkce.code_challenge,"code_challenge_method":"S256",
                            "resource":c.endpoint}
                    if c.scopes:
                        params["scope"]=" ".join(c.scopes)
                    url=str(meta.authorization_endpoint)+"?"+urlencode(params)
                    try:
                        opened=await asyncio.to_thread(opener or webbrowser.open,url)
                    except Exception:
                        raise OAuthError("OAUTH_BROWSER_OPEN_FAILED") from None
                    if not opened:
                        raise OAuthError("OAUTH_BROWSER_OPEN_FAILED")
                    code=await callback.wait(timeout,cancel_event)
                    if cancel_event is not None and cancel_event.is_set():
                        raise OAuthError("OAUTH_CANCELLED")
                    # Mark the possibly consuming token exchange before sending.
                    record["pending"]="authorization_exchange"
                    self._save(c,record)
                    token=await self._token_request(http,meta,client,{
                        "grant_type":"authorization_code","code":code,
                        "redirect_uri":callback.uri,"code_verifier":pkce.code_verifier,
                        "resource":c.endpoint})
                    self._commit_token(c,record,token)

    async def _headers(self,c,*,transport=None,force_refresh=False):
        """Caller must hold lease. Refresh only before beginning a MCP session."""
        record=self._load(c)
        if record["pending"]:
            raise OAuthError("OAUTH_PREVIOUS_OPERATION_UNRESOLVED")
        if not record["token"]:
            raise OAuthError("OAUTH_AUTHORIZATION_REQUIRED")
        client=self._client_info(c,record)
        try:
            token=OAuthToken.model_validate(record["token"])
        except Exception:
            raise OAuthError("OAUTH_STORED_TOKEN_INVALID") from None
        if force_refresh or record["expires_at"] is not None and record["expires_at"]<=time.time()+30:
            if not token.refresh_token:
                raise OAuthError("OAUTH_RECONNECT_REQUIRED")
            async with httpx.AsyncClient(transport=transport,follow_redirects=False,timeout=20) as http:
                meta=await self.discover(c,http)
                record["pending"]="refresh"
                self._save(c,record)
                token=await self._token_request(http,meta,client,{
                    "grant_type":"refresh_token","refresh_token":token.refresh_token,
                    "resource":c.endpoint})
                self._commit_token(c,record,token,refresh=True)
        return {"Authorization":"Bearer "+token.access_token}

    def status(self,identity):
        c=self.registry.get(identity)
        if c.auth!="oauth":
            raise OAuthError("OAUTH_MODE_REQUIRED")
        record=self._load(c)
        return {"enabled":c.enabled,"client_enrolled":bool(record["client"]),
                "token_present":bool(record["token"]),"expires_at":record["expires_at"],
                "pending":record["pending"],"verified_live":False}

    def forget_local(self,identity):
        """Explicit local cleanup. Does not revoke provider credentials."""
        with self.registry.lease(identity):
            c=self.registry.get(identity)
            self.vault.clear(self.registry.binding(c))

    async def revoke(self,identity,*,transport=None):
        """Provider-side revocation, then remove local tokens; retain client."""
        with self.registry.lease(identity):
            c=self._connection(identity,require_enabled=False)
            record=self._load(c)
            if record["pending"]:
                raise OAuthError("OAUTH_PREVIOUS_OPERATION_UNRESOLVED")
            if not record["token"]:
                return
            token=OAuthToken.model_validate(record["token"])
            client=self._client_info(c,record)
            async with httpx.AsyncClient(transport=transport,follow_redirects=False,timeout=20) as http:
                meta=await self.discover(c,http)
                if not meta.revocation_endpoint:
                    raise OAuthError("OAUTH_REVOCATION_NOT_ADVERTISED")
                for value,hint in [(token.refresh_token,"refresh_token"),(token.access_token,"access_token")]:
                    if not value:
                        continue
                    data={"token":value,"token_type_hint":hint}
                    kwargs={}
                    method=client.token_endpoint_auth_method or "none"
                    if method=="client_secret_basic":
                        from urllib.parse import quote_plus
                        kwargs["auth"]=(quote_plus(client.client_id),quote_plus(client.client_secret))
                    else:
                        data["client_id"]=client.client_id
                        if method=="client_secret_post":
                            data["client_secret"]=client.client_secret
                    record["pending"]="revocation"
                    self._save(c,record)
                    try:
                        result=await http.post(str(meta.revocation_endpoint),data=data,**kwargs)
                    except httpx.HTTPError:
                        raise OAuthError("OAUTH_REVOCATION_UNCERTAIN") from None
                    if result.status_code!=200:
                        raise OAuthError(f"OAUTH_REVOCATION_HTTP_{result.status_code}")
                record.update(token=None,expires_at=None,pending=None)
                self._save(c,record)

    @asynccontextmanager
    async def session(self,identity,*,timeout=60):
        """Use one owner-enrolled upstream; no browser, DCR or replay in a call."""
        with self.registry.lease(identity):
            c=self.registry.get(identity)
            if not c.enabled:
                raise ValueError("Connection disabled")
            if c.transport=="stdio":
                from .external_local import verify_launch,environment
                from .external_mcp import local_session
                program,argv,cwd=verify_launch(c)
                env=environment(self.registry,c,self.vault)
                async with local_session(c.alias,program,argv,cwd=cwd,env=env,timeout=timeout) as session:
                    yield session
                return
            headers=await self._headers(c) if c.auth=="oauth" else static_headers(self.registry,c,self.vault)
            async with remote_session(c.alias,c.endpoint,headers=headers,timeout=timeout) as session:
                yield session
