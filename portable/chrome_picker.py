"""Metadata-only witness for ordinary Chrome's native file chooser.

The chooser is opened and operated via normal owner-authorized desktop UI.
This component does not press buttons, inject a path, read credentials or
claim that matching browser metadata proves the exact source path or upload.
"""
from __future__ import annotations

import os
import secrets
import time

from installers.safe_files import InstallError
from .terminal_jobs import get_json, put

PICKER_TTL_SECONDS = 900


def arm(root, config, args, source, info, mtime_ms):
    from .chrome_native import permitted, connection, call
    from .chrome_transfer import new_folder, file_identity

    if not args["selector"].startswith("ref:"):
        raise ValueError("Take a fresh Chrome snapshot and select its file-input reference")
    permitted(root, config)
    conn = connection(root)
    ident = secrets.token_hex(16)
    public = {**args, "transfer_id": ident, "name": source.name,
              "size": info.st_size, "mtime_ms": mtime_ms,
              "expires_ms": int((time.time() + PICKER_TTL_SECONDS) * 1000)}
    folder = new_folder(root, ident, {"kind": "picker", "connection": conn,
                        "args": public, "source": str(source),
                        "source_identity": file_identity(info)}, "picker.json")
    try:
        result = call(root, config, "picker_arm", **public)
        if connection(root) != conn:
            return unknown(ident)
        if result.get("ok") and result.get("state") == "awaiting_picker":
            put(folder / "started.json", {"state": "awaiting_picker"})
            return {"ok": True, "transfer_id": ident, "state": "awaiting_picker",
                    "transport": "native_file_picker", "size": info.st_size,
                    "selection_only": True, "provider_completion": "not_checked",
                    "next": "Use the authorized GUI session: verify the same active Chrome tab and visible upload control, open its native chooser once, verify the chooser is owned by that Chrome window and foreground, select the exact requested path, then check this transfer and provider completion. Do not retry an uncertain selection."}
        if result.get("execution_state") == "not_submitted":
            denied = {"ok": False, "state": "not_submitted", "retry_safe": True,
                      "error": "Native picker could not be armed"}
            put(folder / "result.json", denied)
            return {"transfer_id": ident, **denied}
    except (OSError, ValueError, RuntimeError, InstallError):
        pass
    return unknown(ident)


def unknown(ident):
    return {"ok": False, "transfer_id": ident, "state": "outcome_unknown",
            "retry_safe": False, "provider_completion": "not_checked"}


def status(root, config, ident, folder):
    from .chrome_native import connection, call, permitted
    from .chrome_transfer import open_source, file_identity

    try:
        permitted(root, config)
        record = get_json(folder / "picker.json")
        args = record["args"]
        if args["transfer_id"] != ident or connection(root) != record["connection"]:
            return unknown(ident)
        result = call(root, config, "picker_status", tab_id=args["tab_id"],
                      expected_origin=args["expected_origin"], transfer_id=ident)
        if connection(root) != record["connection"]:
            return unknown(ident)
        state = result.get("state")
        if result.get("ok") is not True:
            return unknown(ident)
        if state == "awaiting_picker":
            return {"ok": True, "transfer_id": ident, "state": state,
                    "selection_only": True, "provider_completion": "not_checked"}
        if state == "picker_cancelled_or_unchanged":
            receipt = {"ok": True, "state": state, "retry_safe": False,
                       "provider_completion": "not_checked"}
        elif state == "selection_observed":
            # Recheck the authorized original. This is not a proof of which
            # local file was chosen by the desktop/user or that the site saved it.
            with open_source(config, record["source"], native=True) as (_, stream, info):
                if (file_identity(info) != record["source_identity"] or
                        os.fstat(stream.fileno()).st_mtime_ns // 1_000_000 != args["mtime_ms"]):
                    return unknown(ident)
            receipt = {"ok": True, "state": state, "bytes": args["size"],
                       "selection_only": True, "path_verified": False,
                       "source_unchanged": True, "retry_safe": False,
                       "provider_completion": "not_checked"}
        else:
            return unknown(ident)
        put(folder / "result.json", receipt)
        return {"transfer_id": ident, **receipt}
    except (OSError, ValueError, RuntimeError, InstallError, KeyError, TypeError):
        return unknown(ident)
