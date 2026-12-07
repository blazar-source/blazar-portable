"""Portable authenticated HTTP transport, loopback only.

TLS reverse proxy and SSH tunnels are owner-managed. Initial remote scope
is Core, Diagnostics, Gateway status and the explicitly enrolled Linux peer.
Other local desktop/mail/audio modules are not exposed by this transport.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
from types import SimpleNamespace
from installers.safe_files import (absolute_path, private_staging, private_new_file,
    read_regular, atomic_json, exclusive_lock, InstallError)
from bridge.server.gateway import create_app as base_app, load_clients, _public_authority
from .settings import read

TOOLS=("gateway_status",)
REMOTE_MODULES=frozenset({"core","diagnostics","gateway","linux-agent"})
CLIENT_ID=re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")

def validate_config(value):
    if not isinstance(value,dict) or set(value)!={"port","public_url"}:
        raise ValueError("Gateway requires a loopback port and optional HTTPS endpoint")
    if type(value["port"]) is not int or not 1024<=value["port"]<=65535:
        raise ValueError("Gateway port must be 1024..65535")
    _public_authority(value["public_url"])

def root_path(config):
    return absolute_path(config.absolute()).with_name(config.name+".gateway")

def registry_path(config):
    return root_path(config)/"clients.json"

def registry(config):
    path=registry_path(config)
    read_regular(path,limit=65536,private=True)
    return load_clients(path)

def validate_client(client_id,role):
    if not isinstance(client_id,str) or not CLIENT_ID.fullmatch(client_id) or role not in {"viewer","operator"}:
        raise ValueError("Invalid client identity or role")

def init(config,client_id,role):
    with exclusive_lock(root_path(config).with_suffix(".gateway-init.lock")):
        return _init(config,client_id,role)

def _init(config,client_id,role):
    read(config)
    validate_client(client_id,role)
    root=root_path(config)
    if root.exists():
        raise ValueError("Gateway registry exists; use gateway-add-client")
    stage=private_staging(root.parent,".gateway-new-")
    token=secrets.token_urlsafe(48)
    try:
        record={"id":client_id,"role":role,"enabled":True,
                "token_sha256":hashlib.sha256(token.encode("ascii")).hexdigest()}
        private_new_file(stage/"clients.json",json.dumps({"version":1,"clients":[record]}).encode())
        private_new_file(stage/(client_id+".token"),(token+"\n").encode("ascii"))
        private_new_file(stage/"audit.jsonl",b"")
        if root.exists():raise ValueError("Gateway registry exists")
        # No replacement of existing installation; cooperative owner commands
        # share a namespace lock.
        stage.rename(root)
    finally:
        if stage.exists():shutil.rmtree(stage)
    return {"ok":True,"client":client_id,"role":role,"credential_file":str(root/(client_id+".token")),
            "public_deployment_verified":False}

def change_client(config,client_id,role=None):
    validate_client(client_id,role or "viewer")
    root=root_path(config);path=registry_path(config)
    with exclusive_lock(root/"clients.lock"):
        original=read_regular(path,limit=65536,private=True)
        clients=load_clients(path)
        existing=next((x for x in clients if x["id"]==client_id),None)
        credential=root/(client_id+".token")
        if role is None:
            if existing is None:raise ValueError("Unknown client")
            existing["enabled"]=False
        else:
            if existing is not None or len(clients)>=100:
                raise ValueError("Client identity already used or registry full")
            token=secrets.token_urlsafe(48)
            private_new_file(credential,(token+"\n").encode("ascii"))
            clients.append({"id":client_id,"role":role,"enabled":True,
                "token_sha256":hashlib.sha256(token.encode("ascii")).hexdigest()})
        atomic_json(path,{"version":1,"clients":clients},hashlib.sha256(original).hexdigest())
    result={"ok":True,"client":client_id,"enabled":role is not None}
    if role is not None:result["credential_file"]=str(credential)
    return result

def preflight(config,value):
    validate_config(value)
    if not any(x["enabled"] for x in registry(config)):
        raise ValueError("Create a local Gateway client registry first")

class ConfigGate:
    def __init__(self,app,config,initial):
        self.app=app;self.config=config;self.initial=initial
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)
        try:
            if read(self.config)!=self.initial:
                raise ValueError("Configuration changed")
            registry(self.config)
        except (ValueError,OSError,InstallError):
            await send({"type":"http.response.start","status":503,
                        "headers":[(b"content-type",b"application/json"),(b"cache-control",b"no-store")]})
            await send({"type":"http.response.body","body":b'{"error":"gateway_configuration_changed_or_unavailable"}'})
            return
        return await self.app(scope,receive,send)

def app(config,settings):
    if "gateway" not in settings["enabled_modules"]:
        raise ValueError("Enable Gateway first")
    value=settings["permissions"].get("gateway")
    preflight(config,value)
    from .server import build
    selected={**settings,"enabled_modules":[x for x in settings["enabled_modules"] if x in REMOTE_MODULES]}
    mcp=build(selected,config)
    root=root_path(config)
    read_regular(root/"audit.jsonl",limit=16_000_000,private=True)
    result=base_app(registry_path(config),value["public_url"],core=SimpleNamespace(server=mcp,BASE=root))
    mcp.audit_path=root/"audit.jsonl"
    return ConfigGate(result,config,settings)

def serve(config,settings):
    import uvicorn
    value=settings["permissions"].get("gateway")
    application=app(config,settings)
    uvicorn.run(application,host="127.0.0.1",port=value["port"],log_level="warning",
                access_log=False,proxy_headers=False)

def register(server,config,settings):
    @server.tool()
    def gateway_status()->dict:
        """Read local Gateway configuration state, not public HTTPS reachability."""
        try:
            current=read(config) if config is not None else {}
            if "gateway" not in current.get("enabled_modules",[]) or current["permissions"].get("gateway")!=settings["permissions"].get("gateway"):
                raise ValueError("Gateway disabled or configuration changed")
            preflight(config,current["permissions"]["gateway"])
            return {"ok":True,"loopback_only":True,"configured":True,"public_deployment_verified":False}
        except (ValueError,OSError,InstallError):
            return {"ok":False,"configured":False}
