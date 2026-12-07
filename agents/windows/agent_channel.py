"""BLAZAR Agent channel v1: stdlib HMAC, no secret on the wire or Bearer fallback.

Both installed copies must stay byte-identical. SSH/TLS still provides payload
confidentiality: this protocol authenticates exact requests and responses only.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import http.client
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PROTOCOL = "hmac-v1"
REQUEST_DOMAIN = "blazar-agent-channel-request-v1"
RESPONSE_DOMAIN = "blazar-agent-channel-response-v1"
MAX_REQUEST_BYTES = 40 * 1024 * 1024
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_HEALTH_BYTES = 64 * 1024
WINDOW_MS = 60_000
MAX_NONCES = 8192
_HEX = re.compile(r"[a-f0-9]{64}\Z")
_EMPTY_SHA = hashlib.sha256(b"").hexdigest()
_PREFIX = "X-Blazar-Agent-"


class ChannelError(ValueError):
    def __init__(self, code: str, status: int = 401, *, outcome_unknown: bool = False):
        super().__init__(code)
        self.code = code
        self.status = status
        self.outcome_unknown = outcome_unknown


def _key(secret: str) -> bytes:
    if not isinstance(secret, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43,256}", secret):
        raise ChannelError("agent pairing secret missing or invalid", 503)
    return hmac.digest(secret.encode("ascii"), b"blazar-agent-channel-key-v1", "sha256")


def _header(headers, name: str) -> str | None:
    if hasattr(headers, "get_all"):
        values = headers.get_all(name, [])
    else:
        values = [value for key, value in headers.items() if key.lower() == name.lower()]
    return values[0] if len(values) == 1 and isinstance(values[0], str) else None


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _mac(key: bytes, fields) -> str:
    return hmac.new(key, "\n".join(fields).encode("ascii"), hashlib.sha256).hexdigest()


def _match(actual: str | None, expected: str) -> bool:
    return bool(isinstance(actual, str) and _HEX.fullmatch(actual)
                and hmac.compare_digest(actual, expected))


def _valid_target(method: str, target: str) -> bool:
    return bool(method in {"GET", "POST"} and isinstance(target, str)
                and target.startswith("/") and not target.startswith("//")
                and len(target) <= 16_384 and target.isascii()
                and not re.search(r"[\x00-\x20\x7f#]", target))


@dataclass(frozen=True)
class RequestContext:
    kind: str
    epoch: str
    method: str
    target: str
    timestamp: str
    nonce: str
    body_sha256: str

    def request_fields(self):
        return (REQUEST_DOMAIN, self.kind, self.epoch, self.method, self.target,
                self.timestamp, self.nonce, self.body_sha256)

    def response_fields(self, epoch: str, status: int, raw: bytes):
        return (RESPONSE_DOMAIN, self.kind, epoch, self.method, self.target,
                self.timestamp, self.nonce, self.body_sha256, str(status), _hash(raw))


class AgentChannel:
    """One instance per Agent process, including its non-persistent epoch/cache."""
    def __init__(self, secret: str, *, now_ms=None, window_ms=WINDOW_MS, max_nonces=MAX_NONCES):
        self._key = _key(secret)
        self.epoch = secrets.token_hex(32)
        self._now_ms = now_ms or (lambda: time.time_ns() // 1_000_000)
        if type(window_ms) is not int or window_ms < 1 or type(max_nonces) is not int or max_nonces < 1:
            raise ValueError("invalid channel limits")
        self._window = window_ms
        self._max_nonces = max_nonces
        self._seen: dict[str, int] = {}
        self._last_clock = 0
        self._lock = threading.Lock()

    def authorize(self, method: str, target: str, headers) -> RequestContext:
        """Authenticate headers/reserve nonce before bounded body I/O; do not dispatch yet."""
        values = [_header(headers, _PREFIX + name) for name in
                  ("Protocol", "Kind", "Epoch", "Timestamp", "Nonce", "Body-SHA256", "Signature")]
        protocol, kind, epoch, stamp, nonce, body_sha, signature = values
        if (protocol != PROTOCOL or kind not in {"hello", "request"}
                or not _valid_target(method, target) or not isinstance(stamp, str)
                or not re.fullmatch(r"0|[1-9][0-9]{0,15}", stamp)
                or not isinstance(nonce, str) or not _HEX.fullmatch(nonce)
                or not isinstance(body_sha, str) or not _HEX.fullmatch(body_sha)):
            raise ChannelError("agent channel authentication required")
        if kind == "hello":
            if epoch != "-" or method != "GET" or target != "/health" or body_sha != _EMPTY_SHA:
                raise ChannelError("invalid agent discovery request")
        elif not _match(epoch, self.epoch):
            raise ChannelError("agent epoch changed; rediscovery required")
        context = RequestContext(kind, epoch, method, target, stamp, nonce, body_sha)
        if not _match(signature, _mac(self._key, context.request_fields())):
            raise ChannelError("agent channel authentication failed")
        with self._lock:
            current = self._now_ms()
            # Do not reopen a replay window if wall time moves backwards after
            # expired entries were pruned. Restart creates a different epoch.
            if current < self._last_clock or abs(current - int(stamp)) > self._window:
                raise ChannelError("agent channel request expired or clock changed")
            self._last_clock = current
            self._seen = {key: expiry for key, expiry in self._seen.items() if expiry >= current}
            if nonce in self._seen or len(self._seen) >= self._max_nonces:
                raise ChannelError("agent channel replay or nonce capacity exceeded")
            self._seen[nonce] = int(stamp) + self._window
        return context

    def verify_body(self, context: RequestContext, raw: bytes) -> None:
        if not _match(_hash(raw), context.body_sha256):
            raise ChannelError("agent request body authentication failed", 400)
        if context.method == "GET" and raw:
            raise ChannelError("GET request body denied", 400)

    def response_headers(self, context: RequestContext, status: int, raw: bytes) -> dict:
        return {_PREFIX + "Protocol": PROTOCOL, _PREFIX + "Epoch": self.epoch,
                _PREFIX + "Nonce": context.nonce,
                _PREFIX + "Response-Signature": _mac(self._key, context.response_fields(self.epoch, status, raw))}


def read_request_body(handler) -> bytes:
    """Only content-length framing; duplicates/chunking/oversize fail explicitly."""
    if handler.headers.get_all("Transfer-Encoding", []):
        raise ChannelError("chunked Agent request denied", 400)
    lengths = handler.headers.get_all("Content-Length", [])
    if not lengths:
        return b""
    if len(lengths) != 1 or not re.fullmatch(r"0|[1-9][0-9]{0,9}", lengths[0]):
        raise ChannelError("invalid Agent content length", 400)
    length = int(lengths[0])
    if length > MAX_REQUEST_BYTES:
        raise ChannelError("Agent request exceeds 40 MiB channel limit", 413)
    previous_timeout = handler.connection.gettimeout()
    try:
        handler.connection.settimeout(60)
        raw = handler.rfile.read(length)
    except (OSError, TimeoutError) as exc:
        raise ChannelError("Agent request body incomplete", 400) from exc
    finally:
        handler.connection.settimeout(previous_timeout)
    if len(raw) != length:
        raise ChannelError("Agent request body incomplete", 400)
    return raw


def send_json(handler, channel: AgentChannel, status: int, payload) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_RESPONSE_BYTES:
        status = 413
        raw = b'{"ok":false,"error":"Agent response exceeds 32 MiB channel limit","channel_protocol":"hmac-v1"}'
    context = getattr(handler, "_channel_context", None)
    authentication = channel.response_headers(context, status, raw) if context is not None else {}
    handler.send_response(status)
    for name, value in {"Content-Type": "application/json; charset=utf-8", "Content-Length": str(len(raw)),
                        "Cache-Control": "no-store", **authentication}.items():
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(raw)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AgentChannelClient:
    """No epoch cache or automatic operation retries: mutations are sent at most once."""
    def __init__(self, secret: str):
        self._key = _key(secret)

    def prepare(self, method: str, target: str, raw: bytes, *, epoch: str = "-", kind="request",
                timestamp: int | None = None, nonce: str | None = None):
        stamp = time.time_ns() // 1_000_000 if timestamp is None else timestamp
        nonce = secrets.token_hex(32) if nonce is None else nonce
        if (not _valid_target(method, target) or kind not in {"hello", "request"}
                or type(stamp) is not int or stamp < 0 or not isinstance(raw, bytes)
                or not isinstance(nonce, str) or not _HEX.fullmatch(nonce)
                or not (epoch == "-" if kind == "hello" else isinstance(epoch, str) and _HEX.fullmatch(epoch))):
            raise ChannelError("invalid Agent request context", 400)
        if len(raw) > MAX_REQUEST_BYTES:
            raise ChannelError("Agent request exceeds 40 MiB channel limit", 413)
        context = RequestContext(kind, epoch, method, target, str(stamp), nonce, _hash(raw))
        headers = {_PREFIX + "Protocol": PROTOCOL, _PREFIX + "Kind": kind, _PREFIX + "Epoch": epoch,
                   _PREFIX + "Timestamp": context.timestamp, _PREFIX + "Nonce": nonce,
                   _PREFIX + "Body-SHA256": context.body_sha256,
                   _PREFIX + "Signature": _mac(self._key, context.request_fields()),
                   "Content-Type": "application/json", "Connection": "close"}
        return context, headers

    def verify_response(self, context: RequestContext, status: int, raw: bytes, headers) -> str:
        epoch = _header(headers, _PREFIX + "Epoch")
        nonce = _header(headers, _PREFIX + "Nonce")
        signature = _header(headers, _PREFIX + "Response-Signature")
        if (_header(headers, _PREFIX + "Protocol") != PROTOCOL or not isinstance(epoch, str)
                or not _HEX.fullmatch(epoch) or not _match(nonce, context.nonce)
                or (context.kind != "hello" and not _match(epoch, context.epoch))
                or not _match(signature, _mac(self._key, context.response_fields(epoch, status, raw)))):
            raise ChannelError("Agent channel authentication failed; matching hmac-v1 peers required")
        # Deliberately no response timestamp-age check: an authenticated /exec
        # may legally take much longer than the incoming replay window.
        return epoch

    def _exchange(self, origin: str, context: RequestContext, headers: dict, raw: bytes, timeout: int,
                  response_limit=MAX_RESPONSE_BYTES):
        request = urllib.request.Request(origin + context.target,
            data=raw if context.method == "POST" else None, method=context.method, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        try:
            try:
                response = opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as error:
                response = error
            with response as stream:
                body = stream.read(response_limit + 1)
                status, response_headers = stream.getcode(), stream.headers
        except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
            raise ChannelError("Agent channel unavailable", 503) from exc
        if len(body) > response_limit:
            raise ChannelError("Agent response exceeds channel limit", 413)
        epoch = self.verify_response(context, status, body, response_headers)
        try:
            result = json.loads(body.decode("utf-8"))
            if not isinstance(result, dict) or type(result.get("ok")) is not bool:
                raise ValueError("object with boolean outcome required")
        except (ValueError, UnicodeError) as exc:
            raise ChannelError("invalid authenticated Agent JSON response", 502) from exc
        if not 200 <= status < 300 and result.get("ok") is not False:
            result = {"ok": False, "error": "authenticated Agent HTTP " + str(status), "channel_protocol": PROTOCOL}
        return result, epoch, status

    def request_json(self, url: str, data: bytes | None = None, method="GET", timeout=120) -> dict:
        try:
            parsed = urllib.parse.urlsplit(url)
            if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
                    or parsed.username is not None or parsed.password is not None or parsed.fragment
                    or not 1024 <= (parsed.port or 80) <= 65535):
                raise ValueError("invalid endpoint")
            host = "[::1]" if parsed.hostname == "::1" else "127.0.0.1"
            origin = "http://" + host + ":" + str(parsed.port)
            target = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
        except (ValueError, TypeError) as exc:
            raise ChannelError("Agent must use a credential-free loopback tunnel", 400) from exc
        raw = b"" if data is None else data
        # Validate before any discovery/network I/O, including body-size limits.
        if not _valid_target(method, target) or not isinstance(raw, bytes) or (method == "GET" and raw):
            raise ChannelError("invalid Agent request", 400)
        if len(raw) > MAX_REQUEST_BYTES:
            raise ChannelError("Agent request exceeds 40 MiB channel limit", 413)
        hello, headers = self.prepare("GET", "/health", b"", kind="hello")
        health, epoch, status = self._exchange(origin, hello, headers, b"", timeout, MAX_HEALTH_BYTES)
        if (status != 200 or health.get("ok") is not True
                or health.get("channel") != {"protocol": PROTOCOL, "epoch": epoch}):
            raise ChannelError("Agent channel discovery failed; matching hmac-v1 peers required")
        if method == "GET" and target == "/health":
            return health
        context, headers = self.prepare(method, target, raw, epoch=epoch)
        try:
            result, _, _ = self._exchange(origin, context, headers, raw, timeout)
        except ChannelError as exc:
            # A POST may already have changed the device when its response is
            # lost, truncated or unauthenticated. Never reissue it. Discovery
            # failures above cannot have submitted the requested operation.
            if method == "POST":
                raise ChannelError("Agent operation outcome unknown; inspect device state before any new action",
                                   502, outcome_unknown=True) from exc
            raise
        return result
