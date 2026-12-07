"""Owner wizard authorization job: local browser handoff, status and cancellation.

Only ephemeral OAuth authorization URLs are returned to the local CSRF-protected
wizard. No codes, tokens, client secret or provider response bodies are exposed.
"""
from __future__ import annotations

import asyncio
import secrets
import threading
from urllib.parse import urlsplit

from .external_manager import open_manager
from .external_oauth import OAuthError
from .external_connections import VaultError, external_backend
from installers.safe_files import InstallError


class Flows:
    def __init__(self,config,*,timeout=180,transport=None):
        self.config=config
        self.timeout=timeout
        self.transport=transport
        self.lock=threading.RLock()
        self.rows={}

    def public(self):
        with self.lock:
            return {identity:{k:v for k,v in row.items()
                    if k in {"id","state","url","error"}}
                    for identity,row in self.rows.items()}

    def _set(self,identity,flow,**fields):
        with self.lock:
            row=self.rows.get(identity)
            if row and row["id"]==flow:
                row.update(fields)

    def start(self,identity):
        if not external_backend():
            raise VaultError("OS-protected credential store unavailable")
        manager=open_manager(self.config)
        if manager is None:
            raise ValueError("Add connection first")
        c=manager.registry.get(identity)
        if not c.enabled or c.auth!="oauth":
            raise ValueError("Enable OAuth connection first")
        with self.lock:
            existing=self.rows.get(identity)
            if existing and existing["state"] in {"starting","browser","cancelling"}:
                return {"ok":True,"flow":existing["id"],"state":existing["state"]}
            # Retain only bounded, secret-free recent receipts.
            if len(self.rows)>=128:
                for key in list(self.rows):
                    if self.rows[key]["state"] not in {"starting","browser","cancelling"}:
                        self.rows.pop(key)
                        if len(self.rows)<128:break
            if len(self.rows)>=128:
                raise ValueError("Too many active OAuth flows")
            flow=secrets.token_urlsafe(18)
            cancel=threading.Event()
            self.rows[identity]={"id":flow,"state":"starting","url":None,
                                  "error":None,"cancel":cancel}
        def opener(url):
            if cancel.is_set():
                return False
            if urlsplit(url).scheme not in {"https","http"}:
                return False
            self._set(identity,flow,state="browser",url=url)
            return True

        async def execute():
            status=manager.oauth.status(identity)
            if status["pending"]:
                raise OAuthError("OAUTH_PREVIOUS_OPERATION_UNRESOLVED")
            if cancel.is_set():
                raise OAuthError("OAUTH_CANCELLED")
            if not status["client_enrolled"]:
                await manager.oauth.register(identity,transport=self.transport)
            if cancel.is_set():
                raise OAuthError("OAUTH_CANCELLED")
            await manager.oauth.authorize(identity,opener=opener,
                timeout=self.timeout,transport=self.transport,cancel_event=cancel)

        def worker():
            try:
                asyncio.run(execute())
                self._set(identity,flow,state="authorized",url=None,error=None)
            except OAuthError as e:
                code=str(e)
                cancelled=code=="OAUTH_CANCELLED" or (cancel.is_set() and code=="OAUTH_BROWSER_OPEN_FAILED")
                self._set(identity,flow,state="cancelled" if cancelled else "failed",
                          url=None,error="OAUTH_CANCELLED" if cancelled else code)
            except InstallError as e:
                code=e.code if e.code in {"LOCKED","EXTERNAL_LEGACY_LOCK","EXTERNAL_LOCK_FAILED","EXTERNAL_LOCK_NOT_PRIVATE"} else "EXTERNAL_LOCAL_OPERATION_FAILED"
                self._set(identity,flow,state="failed",url=None,error=code)
            except Exception:
                self._set(identity,flow,state="failed",url=None,error="OAUTH_OPERATION_FAILED")
        threading.Thread(target=worker,daemon=True,name="external-oauth").start()
        return {"ok":True,"flow":flow,"state":"starting"}

    def cancel(self,identity):
        with self.lock:
            row=self.rows.get(identity)
            if not row or row["state"] not in {"starting","browser","cancelling"}:
                raise ValueError("No active authorization")
            row["cancel"].set()
            row.update(state="cancelling",url=None)
            return {"ok":True}
