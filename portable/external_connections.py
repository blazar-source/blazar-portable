"""Owner-local remote MCP registry and per-connection OS-protected secrets.

The registry contains no credentials. Identity changes require a new enrollment.
Do not expose these management operations as model-callable tools.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from typing import Protocol
from uuid import UUID, uuid4

from installers.safe_files import (
    absolute_path, atomic_json, json_bytes, no_links,
    private_new_file, read_regular,
)
from .external_mcp import credential_headers, endpoint_url, public_tool_name
from .tunnel_runtime_key import _secret_tool, supported_backend
from . import external_secret_service
from .external_lock import external_lock

MAX_RECORD = 256 * 1024


class VaultError(RuntimeError):
    """Fixed public message, never includes provider credentials."""


@dataclass(frozen=True)
class Connection:
    id: str
    alias: str
    endpoint: str
    auth: str
    issuer: str | None = None
    resource_metadata: str | None = None
    authorization_metadata: str | None = None
    callback_port: int = 19741
    scopes: tuple[str, ...] = ()
    header: str | None = None
    enabled: bool = True
    transport: str = "http"
    program: str | None = None
    argv: tuple[str, ...] = ()
    cwd: str | None = None
    files: tuple[tuple[str,str], ...] = ()
    env_names: tuple[str, ...] = ()

    def __post_init__(self):
        if str(UUID(self.id)) != self.id:
            raise ValueError("Invalid connection identity")
        public_tool_name(self.alias, "probe")
        if self.transport=="stdio":
            from .external_local import validate_launch
            if self.endpoint!="" or self.auth!="none" or any((self.issuer,self.resource_metadata,
                    self.authorization_metadata,self.scopes,self.header)):
                raise ValueError("STDIO uses a local launch descriptor, not HTTP credentials")
            if type(self.enabled) is not bool:
                raise ValueError("Invalid connection state")
            validate_launch(self.program,self.argv,self.cwd,self.files,self.env_names)
            return
        if self.transport!="http" or any((self.program,self.argv,self.cwd,self.files,self.env_names)):
            raise ValueError("Invalid HTTP transport descriptor")
        endpoint_url(self.endpoint)
        if self.auth not in {"none", "bearer", "api_key", "oauth"}:
            raise ValueError("Unsupported authentication mode")
        if type(self.enabled) is not bool or type(self.callback_port) is not int or not 1 <= self.callback_port <= 65535:
            raise ValueError("Invalid connection options")
        if not isinstance(self.scopes, tuple) or len(set(self.scopes)) != len(self.scopes):
            raise ValueError("Invalid OAuth scopes")
        if any(not isinstance(s,str) or not re.fullmatch(r"[A-Za-z0-9._:/-]+",s) for s in self.scopes):
            raise ValueError("Invalid OAuth scope")
        if self.auth == "oauth":
            if self.header is not None or not all((self.issuer,self.resource_metadata,self.authorization_metadata)):
                raise ValueError("OAuth requires approved issuer and discovery URLs")
            for u in (self.issuer,self.resource_metadata,self.authorization_metadata):
                endpoint_url(u)
        elif any((self.issuer,self.resource_metadata,self.authorization_metadata,self.scopes)):
            raise ValueError("OAuth metadata is only valid for OAuth connections")
        if self.auth == "api_key":
            if not self.header:
                raise ValueError("API key header required")
            credential_headers({self.header:"fixture"})
        elif self.header is not None:
            raise ValueError("Custom header only valid for API key auth")

    @classmethod
    def from_record(cls, record):
        if not isinstance(record,dict) or not isinstance(record.get("scopes"),list):
            raise ValueError("Invalid connection record")
        data=dict(record)
        for key in ("scopes","argv","env_names"):
            if key in data:
                if not isinstance(data[key],list): raise ValueError("Invalid connection record")
                data[key]=tuple(data[key])
        if "files" in data:
            if not isinstance(data["files"],list) or any(not isinstance(v,list) for v in data["files"]):
                raise ValueError("Invalid reviewed files")
            data["files"]=tuple(tuple(v) for v in data["files"])
        return cls(**data)


class Registry:
    def __init__(self, path: Path):
        self.path = absolute_path(path)
        if not self.path.parent.is_dir():
            raise ValueError("Owner registry directory must exist")

    def _read(self):
        no_links(self.path)
        if not self.path.exists():
            return None, {}
        raw = read_regular(self.path, limit=MAX_RECORD, private=True)
        doc = json.loads(raw)
        if not isinstance(doc,dict) or set(doc)!={"version","connections"} or doc["version"] != 1 or not isinstance(doc["connections"],list):
            raise ValueError("Invalid external MCP registry")
        records = [Connection.from_record(v) for v in doc["connections"]]
        result = {c.id:c for c in records}
        if len(result)!=len(records) or len({c.alias for c in records})!=len(records):
            raise ValueError("Duplicate connection identity")
        return raw,result

    def list(self) -> tuple[Connection,...]:
        return tuple(self._read()[1].values())

    def get(self, identity: str) -> Connection:
        return self._read()[1][identity]

    def _mutate(self, change):
        with external_lock(self.path.with_suffix(".lock")):
            raw, records = self._read()
            result = change(records)
            value = {"version":1,"connections":[asdict(c) for c in records.values()]}
            if len(json_bytes(value))>MAX_RECORD:
                raise ValueError("Registry exceeds storage limit")
            if raw is None:
                private_new_file(self.path,json_bytes(value))
            else:
                atomic_json(self.path,value,hashlib.sha256(raw).hexdigest())
            return result

    def add(self, **fields) -> Connection:
        connection = Connection(id=str(uuid4()),**fields)
        def change(records):
            if any(c.alias==connection.alias for c in records.values()):
                raise ValueError("Connection alias already exists")
            records[connection.id]=connection
            return connection
        return self._mutate(change)

    def _set_enabled(self, identity: str, enabled: bool) -> Connection:
        def change(records):
            record=asdict(records[identity])
            record["enabled"]=enabled
            records[identity]=Connection(**record)
            return records[identity]
        return self._mutate(change)

    def set_enabled(self, identity: str, enabled: bool) -> Connection:
        with self.lease(identity):
            return self._set_enabled(identity,enabled)

    def review_local(self,identity):
        """Reapprove exact existing STDIO launch, without changing its credentials."""
        from .external_local import file_hash,verify_launch
        with self.lease(identity):
            current=self.get(identity)
            if current.transport!="stdio":
                raise ValueError("STDIO connection required")
            fields=asdict(current)
            fields["files"]=tuple((path,file_hash(path)) for path,_ in current.files)
            updated=Connection(**fields)
            verify_launch(updated)
            def change(records):
                if records.get(identity)!=current:
                    raise ValueError("Connection changed")
                records[identity]=updated
                return updated
            return self._mutate(change)

    def lease(self, identity: str):
        # Serialize owner-local operations and token refresh across processes.
        if str(UUID(identity))!=identity:
            raise ValueError("Invalid connection identity")
        return external_lock(self.path.with_name("external-"+identity+".lease"))

    def remove(self, identity: str, vault: SecretBackend):
        # Local deletion only, never claim remote provider revocation.
        # If secret removal fails the registry remains recoverable and disabled.
        with self.lease(identity):
            connection=self._set_enabled(identity,False)
            if connection.auth!="none" or connection.env_names:
                vault.clear(self.binding(connection))
            self._mutate(lambda records:records.pop(identity))

    def binding(self, connection: Connection) -> str:
        # Unique per local registry, enrollment, resource, auth mode and issuer.
        record=[os.path.normcase(str(self.path)),connection.id,
                connection.endpoint,connection.auth,connection.issuer]
        # Preserve bindings of existing HTTP enrollments, including Tripo.
        if connection.transport=="stdio":
            record.extend([connection.transport,connection.program,connection.argv,
                           connection.cwd,tuple(path for path,_ in connection.files),connection.env_names])
        return hashlib.sha256(json.dumps(record,separators=(",",":")).encode()).hexdigest()


class SecretBackend(Protocol):
    def load(self, binding: str) -> dict | None: ...
    def save(self, binding: str, record: dict) -> None: ...
    def clear(self, binding: str) -> None: ...


def external_backend():
    backend=supported_backend()
    if backend:
        return backend
    if os.name!="nt" and external_secret_service.available():
        return "Linux Secret Service (system GI)"
    return None


class NativeVault:
    """Windows DPAPI CurrentUser / Linux Secret Service; no plaintext fallback."""
    def __init__(self, directory: Path):
        self.directory=absolute_path(directory)
        if not self.directory.is_dir():
            raise VaultError("Owner vault directory must exist")

    @staticmethod
    def _check(binding):
        if not isinstance(binding,str) or not re.fullmatch("[a-f0-9]{64}",binding):
            raise VaultError("Invalid credential binding")

    def _path(self,binding):
        self._check(binding)
        return self.directory/(binding+".external.dpapi")

    def _attributes(self,binding):
        self._check(binding)
        return ["blazar","external-mcp-v1","binding",binding]

    def _backend(self):
        backend=external_backend()
        if backend is None:
            raise VaultError("OS-protected credential store unavailable")
        return backend

    def load(self,binding):
        try:
            self._check(binding)
            backend=self._backend()
            if backend=="Windows DPAPI":
                import win32crypt
                path=self._path(binding)
                no_links(path)
                if not path.exists():
                    return None
                raw=read_regular(path,limit=MAX_RECORD,private=True)
                _,raw=win32crypt.CryptUnprotectData(raw,binding.encode(),None,None,1)
            elif backend=="Linux Secret Service (system GI)":
                result=external_secret_service.run("lookup",binding)
                if result.returncode==3:
                    return None
                if result.returncode:
                    raise VaultError("Secret Service lookup failed")
                raw=result.stdout.encode()
            else:
                result=_secret_tool(["lookup",*self._attributes(binding)])
                if result.returncode:
                    if result.returncode==1 and not result.stderr.strip():
                        return None
                    raise VaultError("Secret Service lookup failed")
                raw=result.stdout.encode()
            if len(raw)>MAX_RECORD:
                raise VaultError("Credential record exceeds storage limit")
            data=json.loads(raw)
            if not isinstance(data,dict) or data.get("binding")!=binding or not isinstance(data.get("record"),dict):
                raise VaultError("Credential binding mismatch")
            return data["record"]
        except VaultError:
            raise
        except Exception:
            raise VaultError("Protected credential record unavailable") from None

    def save(self,binding,record):
        try:
            self._check(binding)
            raw=json_bytes({"binding":binding,"record":record})
            if len(raw)>MAX_RECORD:
                raise VaultError("Credential record exceeds storage limit")
            backend=self._backend()
            if backend=="Windows DPAPI":
                import win32crypt
                path=self._path(binding)
                if path.exists():
                    # Prove old file is owned and private before replacement.
                    read_regular(path,limit=MAX_RECORD,private=True)
                data=win32crypt.CryptProtectData(raw,"BLAZAR External MCP",
                    binding.encode(),None,None,1)
                if len(data)>MAX_RECORD:
                    raise VaultError("Protected credential record too large")
                temp=path.with_name("."+path.name+"-"+secrets.token_hex(12)+".tmp")
                private_new_file(temp,data)
                try:
                    os.replace(temp,path)
                finally:
                    if temp.exists():
                        temp.unlink()
            elif backend=="Linux Secret Service (system GI)":
                result=external_secret_service.run("store",binding,raw.decode())
                if result.returncode:
                    raise VaultError("Secret Service rejected credential update")
            else:
                result=_secret_tool(["store","--label","BLAZAR External MCP",
                    *self._attributes(binding)],secret=raw.decode())
                if result.returncode:
                    raise VaultError("Secret Service rejected credential update")
            if self.load(binding)!=record:
                raise VaultError("Credential update not verified")
        except VaultError:
            raise
        except Exception:
            raise VaultError("Protected credential update failed") from None

    def clear(self,binding):
        try:
            if self.load(binding) is None:
                return
            backend=self._backend()
            if backend=="Windows DPAPI":
                path=self._path(binding)
                no_links(path)
                path.unlink()
            elif backend=="Linux Secret Service (system GI)":
                result=external_secret_service.run("clear",binding)
                if result.returncode not in (0,3):
                    raise VaultError("Secret Service deletion failed")
            else:
                result=_secret_tool(["clear",*self._attributes(binding)])
                if result.returncode:
                    raise VaultError("Secret Service deletion failed")
            if self.load(binding) is not None:
                raise VaultError("Credential deletion not verified")
        except VaultError:
            raise
        except Exception:
            raise VaultError("Protected credential deletion failed") from None


def save_static(registry: Registry, identity: str, vault: SecretBackend, secret: str):
    with registry.lease(identity):
        connection=registry.get(identity)
        if connection.auth not in {"bearer","api_key"}:
            raise ValueError("Static credential mode required")
        name=connection.header if connection.auth=="api_key" else "Authorization"
        value=secret if connection.auth=="api_key" else "Bearer "+secret
        if not secret:
            raise ValueError("Empty credential")
        credential_headers({name:value})
        vault.save(registry.binding(connection),{"kind":"static","secret":secret})


def static_headers(registry: Registry, connection: Connection, vault: SecretBackend):
    current=registry.get(connection.id)
    if current!=connection or not current.enabled:
        raise ValueError("Connection disabled or changed")
    if current.auth=="none":
        return {}
    if current.auth not in {"bearer","api_key"}:
        raise ValueError("OAuth required")
    record=vault.load(registry.binding(connection))
    if not record or record.get("kind")!="static" or not record.get("secret"):
        raise VaultError("Credential enrollment required")
    secret=record["secret"]
    return credential_headers({current.header:secret} if current.auth=="api_key"
                              else {"Authorization":"Bearer "+secret})
