"""Unprivileged, opaque relay to an explicitly owner-installed local broker."""
import json
import socket
import struct

SOCKET = "/run/blazar-am02-admin/broker.sock"
MAX_WIRE = 262144
MAX_REPLY = 524288

def relay_admin(envelope, address=SOCKET, *, expected_uid=0):
    submitted = False
    try:
        if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
            raise ValueError("signed_admin_request_required")
        raw = json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode("ascii")+b"\n"
        if len(raw) > MAX_WIRE: raise ValueError("admin_request_too_large")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(12)
            sock.connect(address)
            _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != expected_uid: raise ValueError("admin_broker_identity_mismatch")
            submitted = True
            sock.sendall(raw)
            with sock.makefile("rb") as stream: data = stream.readline(MAX_REPLY+1)
        if len(data) > MAX_REPLY or not data.endswith(b"\n"): raise ValueError("admin_response_invalid")
        result = json.loads(data)
        if not isinstance(result, dict) or type(result.get("ok")) is not bool:
            raise ValueError("admin_response_invalid")
        return result
    except (OSError, ValueError, TypeError):
        return {"ok": False, "error_code": "admin_outcome_unknown" if submitted else "admin_unavailable",
                "error": "inspect the stable job ID; do not replay" if submitted else "owner administrative service not available",
                "outcome_unknown": submitted, "retry_safe": False,
                "execution_state": "unknown" if submitted else "not_submitted"}
