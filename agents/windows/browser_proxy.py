"""BLAZAR Browser Skills (Sprint 4G) — local Playwright Worker proxy.

Windows Agent owns an HMAC-authenticated connection to its own separate Node
Playwright child listening only on 127.0.0.1:7400. An ephemeral, browser-only
key is passed solely in the child's environment, never over HTTP. The Agent
pairing credential is not an input to this module.
"""
from __future__ import annotations

import atexit
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request

if __package__:
    from .chrome_support import canonical_exe, policy_paths
    from .browser_job import OwnedBrowserWorkerJob
else:
    from chrome_support import canonical_exe, policy_paths
    from browser_job import OwnedBrowserWorkerJob


class BrowserProxyError(ValueError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class BrowserProxy:
    ROUTES = {
        "sessions": ("GET", "/browser/sessions"),
        "start": ("POST", "/browser/start"),
        "navigate": ("POST", "/browser/navigate"),
        "snapshot": ("POST", "/browser/snapshot"),
        "action": ("POST", "/browser/action"),
        "screenshot": ("POST", "/browser/screenshot"),
        "close": ("POST", "/browser/close"),
    }
    VERSION = "0.4.3"
    REQUEST_DOMAIN = "blazar-browser-request-v1"
    RESPONSE_DOMAIN = "blazar-browser-response-v1"
    MAX_RESPONSE = 200_000

    def __init__(self, root: str | Path, port: int = 7400, *, node_path: Path | None = None):
        self.root = Path(root)
        self.node_path = Path(node_path) if node_path is not None else None
        self.port = int(port)
        if not 1 <= self.port <= 65535:
            raise BrowserProxyError("invalid browser worker port")
        self.url = "http://127.0.0.1:" + str(self.port)
        self._lock = threading.RLock()
        self._key = secrets.token_bytes(32)
        self._process: subprocess.Popen | None = None
        self._worker_job: OwnedBrowserWorkerJob | None = None
        self.policy_file = self.root.parent / "gui_apps.json"
        atexit.register(self.shutdown)

    def _selected_executable(self) -> str:
        paths = policy_paths(self.policy_file)
        if not paths:
            raise BrowserProxyError("Chrome is disabled; enable and verify its exact path in setup")
        if len(paths) != 1:
            raise BrowserProxyError("isolated browser worker requires one explicit Chrome path")
        return next(iter(paths))

    def _request(self, method: str, route: str, body: dict | None = None, timeout=25) -> dict:
        if method not in {"GET", "POST"} or not re.fullmatch(r"/[a-z/]+", route):
            raise BrowserProxyError("invalid browser request route")
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else b""
        if len(payload) > 20_000:
            raise BrowserProxyError("browser request too large")
        timestamp = str(time.time_ns() // 1_000_000)
        nonce = secrets.token_hex(24)
        key = self._key
        message = "\n".join((self.REQUEST_DOMAIN, method, route, timestamp, nonce,
                              hashlib.sha256(payload).hexdigest())).encode("utf-8")
        headers = {"Content-Type": "application/json",
                   "X-Blazar-Timestamp": timestamp, "X-Blazar-Nonce": nonce,
                   "X-Blazar-Signature": hmac.new(key, message, hashlib.sha256).hexdigest()}
        request = urllib.request.Request(
            self.url + route, data=payload if body is not None else None, headers=headers, method=method
        )
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            try:
                response = opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as exc:
                # An HTTP error is still an untrusted response. Authenticate
                # its exact bytes and status before assigning it any meaning.
                response = exc
            with response as res:
                raw = res.read(self.MAX_RESPONSE + 1)
                status = res.getcode()
                response_nonces = res.headers.get_all("X-Blazar-Nonce", [])
                signatures = res.headers.get_all("X-Blazar-Response-Signature", [])
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise BrowserProxyError("browser worker unavailable") from exc
        if len(raw) > self.MAX_RESPONSE:
            raise BrowserProxyError("browser response too large")
        message = "\n".join((self.RESPONSE_DOMAIN, nonce, str(status),
                              hashlib.sha256(raw).hexdigest())).encode("utf-8")
        expected = hmac.new(key, message, hashlib.sha256).hexdigest()
        if (len(response_nonces) != 1 or len(signatures) != 1
                or not re.fullmatch(r"[a-f0-9]{48}", response_nonces[0])
                or not re.fullmatch(r"[a-f0-9]{64}", signatures[0])
                or not hmac.compare_digest(response_nonces[0], nonce)
                or not hmac.compare_digest(signatures[0], expected)):
            raise BrowserProxyError("browser worker authentication failed; restart its owner explicitly")
        if not 200 <= status < 300:
            raise BrowserProxyError("browser HTTP " + str(status))
        try:
            result = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BrowserProxyError("invalid browser response") from exc
        if not isinstance(result, dict):
            raise BrowserProxyError("invalid browser response")
        return result

    def _worker_info(self) -> dict | None:
        process = self._process
        if process is None or process.poll() is not None:
            return None
        try:
            response = self._request("GET", "/health", timeout=2)
            if (self._process is process and process.poll() is None
                    and response.get("ok") is True and response.get("worker") == "blazar-browser"):
                return response
        except BrowserProxyError:
            pass
        return None

    def _health(self, executable: str) -> bool:
        info = self._worker_info()
        return bool(info and info.get("version") == self.VERSION
                    and canonical_exe(info.get("executable_path")) == executable)

    def _existing_worker(self, executable: str) -> bool:
        if self._process is not None and self._process.poll() is not None:
            self._process = None
            if self._worker_job is not None:
                self._worker_job.close()
                self._worker_job = None
        if self._process is None:
            self._assert_endpoint_unoccupied()
            return False
        info = self._worker_info()
        if info is None:
            raise BrowserProxyError("owned browser worker is unavailable or authentication failed; restart its owner explicitly")
        if (info.get("version") != self.VERSION
                or canonical_exe(info.get("executable_path")) != executable):
            raise BrowserProxyError("running browser worker has a different version or Chrome path; restart your worker explicitly")
        return True

    def _assert_endpoint_unoccupied(self) -> None:
        # This is only a preflight, not identity proof: startup still verifies
        # both the owned Popen handle and a fresh, signed health response.
        try:
            # Windows can take about two seconds to refuse an unused loopback
            # port. A shorter timeout confuses that refusal with an unknown
            # endpoint. Only an actual ConnectionRefusedError permits startup;
            # timeout, access denial and a successful connection still refuse.
            connection = socket.create_connection(("127.0.0.1", self.port), timeout=3)
        except ConnectionRefusedError:
            return
        except OSError as exc:
            raise BrowserProxyError("cannot verify browser endpoint ownership") from exc
        else:
            connection.close()
            raise BrowserProxyError("browser endpoint belongs to an unowned process; stop or restart its owner explicitly")

    def _node_executable(self) -> str | None:
        if self.node_path is not None:
            # An explicitly enrolled bundled Node never falls back to PATH.
            if (not self.node_path.is_absolute() or self.node_path.name.lower() != "node.exe"
                    or self.node_path.is_symlink() or not self.node_path.is_file()):
                return None
            return str(self.node_path)
        return shutil.which("node.exe")

    def _ensure_worker(self, executable: str) -> None:
        with self._lock:
            if self._existing_worker(executable):
                return
            script = self.root / "server.cjs"
            dependency = self.root / "node_modules" / "playwright-core" / "package.json"
            if not script.is_file() or not dependency.is_file():
                raise BrowserProxyError("Playwright worker package not installed")
            node = self._node_executable()
            if not node:
                raise BrowserProxyError("Node.js executable not found")
            capture = self.root.parent / "browser-captures"
            capture.mkdir(parents=True, exist_ok=True)
            env = os.environ.copy()
            # The browser key is independent of the Agent credential. Clear
            # legacy auth/testing hooks; never put either key in argv or logs.
            for name in ("BLAZAR_BROWSER_TEST_MODE", "BLAZAR_BROWSER_TOKEN",
                         "BLAZAR_AGENT_KEY", "BLAZAR_AGENT_TOKEN", "NODE_OPTIONS", "NODE_PATH"):
                env.pop(name, None)
            self._key = secrets.token_bytes(32)
            env["BLAZAR_BROWSER_KEY"] = self._key.hex()
            env["BLAZAR_BROWSER_PORT"] = str(self.port)
            env["BLAZAR_BROWSER_CAPTURE_DIR"] = str(capture)
            env["BLAZAR_BROWSER_EXECUTABLE"] = executable
            env["BLAZAR_BROWSER_PROFILE_ROOT"] = str(self.root.parent / "browser-workspaces")
            env["BLAZAR_BROWSER_UPLOAD_ROOT"] = str(self.root.parent / "browser-upload-grants")
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            log = self.root / "worker-output.log"
            # The Agent owns this non-inheritable Windows Job Object handle.
            # On a forceful Agent exit the kernel reaps its worker + Chromium
            # descendants; no PID enumeration or personal Chrome termination.
            try:
                job = OwnedBrowserWorkerJob() if os.name == "nt" else None
            except OSError as exc:
                raise BrowserProxyError("cannot establish isolated browser worker ownership") from exc
            try:
                with log.open("ab") as output:
                    proc = subprocess.Popen(
                        [node, str(script)], cwd=str(self.root),
                        env=env, stdin=subprocess.DEVNULL,
                        stdout=output, stderr=output,
                        shell=False, creationflags=flags,
                    )
                try:
                    if job is not None:
                        job.assign_new_child(proc)
                except (OSError, ValueError) as exc:
                    # Only the Popen child we just created can be stopped.
                    try:
                        proc.terminate()
                        proc.wait(timeout=5)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                    raise BrowserProxyError("cannot assign isolated worker to owner job") from exc
            except (OSError, BrowserProxyError) as exc:
                if job is not None:
                    job.close()
                if isinstance(exc, BrowserProxyError):
                    raise
                raise BrowserProxyError("failed to start browser worker") from exc
            self._worker_job = job
            self._process = proc
            for _ in range(30):
                if proc.poll() is not None:
                    self._process = None
                    if self._worker_job is not None:
                        self._worker_job.close()
                        self._worker_job = None
                    raise BrowserProxyError("browser worker stopped at startup; if the endpoint is occupied, restart its owner explicitly")
                if self._health(executable):
                    return
                time.sleep(0.2)
            self.shutdown()
            raise BrowserProxyError("browser worker startup timeout")

    def shutdown(self) -> None:
        """Close only our spawned worker; kernel job closes its descendants."""
        with self._lock:
            process = self._process
            self._process = None
            job = self._worker_job
            self._worker_job = None
            try:
                if process is None or process.poll() is not None:
                    return
                # Try authenticated graceful shutdown before JobObject cleanup.
                # Unknown/unowned endpoints are NEVER adopted or signaled.
                try:
                    reply = self._request("POST", "/browser/shutdown", {}, timeout=25)
                    if reply.get("ok") is True and reply.get("shutdown") is True:
                        process.wait(timeout=5)
                        return
                except (BrowserProxyError, OSError, subprocess.TimeoutExpired):
                    pass
                if process.poll() is not None:
                    return
                try:
                    process.terminate()
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                        process.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                except OSError:
                    pass
            finally:
                # Closing this handle reaps only the worker assigned to it and
                # its children. Never enumerate/kill an unrelated PID.
                if job is not None:
                    job.close()

    def run(self, action: str, body: dict | None = None) -> dict:
        if action not in self.ROUTES:
            return {"ok": False, "error": "unsupported browser action"}
        if body is not None and not isinstance(body, dict):
            return {"ok": False, "error": "browser input must be an object"}
        try:
            if action == "close":
                # Revocation must not prevent closing an already-created
                # isolated context. Never start a worker just to close one.
                info = self._worker_info()
                if not info or info.get("version") != self.VERSION:
                    raise BrowserProxyError("compatible browser worker is not running")
            else:
                executable = self._selected_executable()
                self._ensure_worker(executable)
                if self._selected_executable() != executable:
                    raise BrowserProxyError("Chrome policy changed before browser action")
            method, route = self.ROUTES[action]
            timeout = 135 if action in {"start", "navigate", "action"} else 40
            response = self._request(method, route, body if method == "POST" else None, timeout=timeout)
            return response
        except BrowserProxyError as exc:
            return {"ok": False, "error": str(exc)}

    def status(self) -> dict:
        try:
            executable = self._selected_executable()
        except BrowserProxyError as exc:
            return {"ok": True, "enabled": False, "available": False,
                    "worker_version": self.VERSION, "endpoint": "loopback only", "state": "DISABLED", "reason": str(exc)}
        try:
            with self._lock:
                available = self._existing_worker(executable)
                if not available:
                    script = self.root / "server.cjs"
                    dependency = self.root / "node_modules" / "playwright-core" / "package.json"
                    if not script.is_file() or not dependency.is_file():
                        raise BrowserProxyError("Playwright worker package not installed")
                    if not self._node_executable():
                        raise BrowserProxyError("Node.js executable not found")
            return {"ok": True, "enabled": True, "available": available,
                    "ready": True, "state": "RUNNING" if available else "READY",
                    "worker_version": self.VERSION, "endpoint": "loopback only"}
        except BrowserProxyError as exc:
            return {"ok": True, "enabled": True, "available": False, "ready": False,
                    "state": "ERROR", "worker_version": self.VERSION, "endpoint": "loopback only", "reason": str(exc)}

