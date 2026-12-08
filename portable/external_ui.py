"""Owner-local wizard actions; no remote management or secret output."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

from .external_connections import save_static, VaultError, external_backend
from .external_manager import open_manager, discover_offer
from .external_oauth import OAuthError
from .tunnel_runtime_key import _native_windows_secret_dialog, _native_linux_secret_dialog


def state(config):
    from .settings import read
    try:
        read(config)
    except (ValueError,OSError):
        return {"configured":False,"connections":[],"vault":external_backend()}
    m=open_manager(config)
    from .computer_use_setup import supported
    return {"configured":True,"connections":m.status() if m else [],
            "vault":external_backend(),"computer_use_available":supported()}


def _prompt():
    return (_native_windows_secret_dialog if os.name=="nt" else _native_linux_secret_dialog)(external=True)


def dispatch(config,action,payload,*,prompt=None,opener=None):
    if not isinstance(payload,dict):
        raise ValueError("Invalid request")
    if action=="discover":
        if set(payload)!={"endpoint"}:
            raise ValueError("Invalid discovery request")
        return {"ok":True,**asyncio.run(discover_offer(payload["endpoint"]))}
    if payload.get("confirm")!=action:
        raise ValueError("Explicit local action required")
    if action=="prepare-computer-use":
        if set(payload)!={"confirm"}:
            raise ValueError("Invalid Computer Use preparation")
        from .computer_use_setup import prepare
        # The owner must use the ordinary Add MCP and Publish actions.
        # Preparing a runtime does not grant GUI access or expose new tools.
        return {"ok":True,"descriptor":prepare(config)}
    if action=="add-stdio":
        if set(payload)!={"confirm","alias","program","argv","cwd","review_files","env_names"}:
            raise ValueError("Invalid STDIO enrollment")
        from .external_local import descriptor
        fields=descriptor(payload["program"],payload["argv"],payload["cwd"],
                          payload["review_files"],payload["env_names"])
        m=open_manager(config,create=True)
        c=m.registry.add(alias=payload["alias"],endpoint="",auth="none",transport="stdio",**fields)
        return {"ok":True,"id":c.id}
    if action=="add":
        allowed={"confirm","alias","endpoint","auth","issuer","resource_metadata",
                 "authorization_metadata","callback_port","scopes","header"}
        if set(payload)-allowed or not {"alias","endpoint","auth"}<=set(payload):
            raise ValueError("Invalid connection fields")
        fields={k:v for k,v in payload.items() if k!="confirm"}
        fields["scopes"]=tuple(fields.get("scopes") or ())
        m=open_manager(config,create=True)
        c=m.registry.add(**fields)
        return {"ok":True,"id":c.id}
    m=open_manager(config)
    if m is None:
        raise ValueError("Add connection first")
    identity=payload.get("id")
    c=m.registry.get(identity)
    if action=="set-stdio-env":
        if set(payload)!={"confirm","id","name"} or c.transport!="stdio" or payload["name"] not in c.env_names:
            raise ValueError("Invalid local environment enrollment")
        if not external_backend():
            raise VaultError("OS-protected credential store unavailable")
        raw=(prompt or _prompt)()
        if raw is None:
            return {"ok":True,"cancelled":True}
        from .external_local import set_env
        set_env(m.registry,identity,m.vault,payload["name"],raw)
        return {"ok":True}
    if action=="enroll-client":
        if set(payload) not in ({"confirm","id","client_id"},{"confirm","id","client_id","auth_method"}):
            raise ValueError("Invalid client enrollment fields")
        if not isinstance(payload["client_id"],str) or not payload["client_id"].strip():
            raise ValueError("Enter independently issued client ID")
        method=payload.get("auth_method","none")
        if c.auth!="oauth" or method not in {"none","client_secret_basic","client_secret_post"}:
            raise ValueError("Unsupported client authentication method")
        if not external_backend():
            raise VaultError("OS-protected credential store unavailable")
        record={"client_id":payload["client_id"].strip(),
            "redirect_uris":[f"http://127.0.0.1:{c.callback_port}/callback"],
            "grant_types":["authorization_code","refresh_token"],
            "response_types":["code"],"token_endpoint_auth_method":method}
        if method!="none":
            raw=(prompt or _prompt)()
            if raw is None:
                return {"ok":True,"cancelled":True}
            record["client_secret"]=raw
        m.oauth.enroll_client(identity,record)
        return {"ok":True}
    if action=="attach-skill":
        if set(payload)!={"confirm","id","path"}:
            raise ValueError("Invalid skill enrollment fields")
        return {"ok":True,"file_count":m.attach_skill(identity,Path(payload["path"]))}
    if set(payload)!={"confirm","id"}:
        raise ValueError("Invalid request fields")
    if action=="secret":
        if not external_backend():
            raise VaultError("OS-protected credential store unavailable")
        raw=(prompt or _prompt)()
        if raw is None:
            return {"ok":True,"cancelled":True}
        save_static(m.registry,identity,m.vault,raw)
    elif action=="authorize":
        if not external_backend():
            raise VaultError("OS-protected credential store unavailable")
        async def login():
            status=m.oauth.status(identity)
            if status["pending"]:
                raise OAuthError("OAUTH_PREVIOUS_OPERATION_UNRESOLVED")
            if not status["client_enrolled"]:
                await m.oauth.register(identity)
            await m.oauth.authorize(identity,opener=opener)
        asyncio.run(login())
    elif action=="review-stdio":
        m.registry.review_local(identity)
    elif action=="refresh":
        return {"ok":True,"tool_count":asyncio.run(m.refresh(identity))}
    elif action=="enable":
        m.registry.set_enabled(identity,True)
    elif action=="disable":
        m.registry.set_enabled(identity,False)
    elif action=="revoke":
        asyncio.run(m.oauth.revoke(identity))
        m.registry.set_enabled(identity,False)
    elif action=="forget":
        m.oauth.forget_local(identity)
        m.registry.set_enabled(identity,False)
    elif action=="remove":
        m.remove(identity)
    else:
        raise ValueError("Unknown external MCP action")
    return {"ok":True}
