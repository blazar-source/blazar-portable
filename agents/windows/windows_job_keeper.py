"""Retain a single existing Windows job across the creating Agent's lifetime.

Private stdio protocol only. Handles are duplicated into this exact process by
its parent; this helper never opens a process by PID, creates/assigns/terminates a
job, reads configuration, or opens network connections. A broken parent pipe is
not permission to release a live job. No kill-on-close policy is installed.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
import re
import sys
import time

PROTOCOL = "blazar-windows-job-keeper-v1"
MAX_FRAME = 4096


def decimal_uint64(value, *, positive=False):
    if not isinstance(value, str) or re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", value) is None:
        raise ValueError("noncanonical decimal identity")
    number = int(value)
    if number > (1 << 64) - 1 or (positive and number == 0):
        raise ValueError("identity outside uint64")
    return number


def validate_request(value):
    fields = {"protocol", "execution_id", "job_handle", "process_handle", "root_pid", "root_created", "keeper_pid", "keeper_created"}
    if not isinstance(value, dict) or set(value) != fields or value["protocol"] != PROTOCOL:
        raise ValueError("invalid keeper frame")
    if (not isinstance(value["execution_id"], str)
            or re.fullmatch(r"[0-9a-f]{32}", value["execution_id"]) is None):
        raise ValueError("invalid execution identity")
    for key in ("root_pid", "keeper_pid"):
        if type(value[key]) is not int or not 0 < value[key] <= 0xFFFFFFFF:
            raise ValueError("invalid process identity")
    for key in ("root_created", "keeper_created"):
        decimal_uint64(value[key], positive=True)
    for key in ("job_handle", "process_handle"):
        decimal_uint64(value[key], positive=True)
    if value["job_handle"] == value["process_handle"] or value["root_pid"] == value["keeper_pid"]:
        raise ValueError("keeper must be distinct from the command")
    return value


def read_frame(stream):
    raw = stream.readline(MAX_FRAME + 1)
    if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
        raise ValueError("incomplete or oversized keeper frame")
    # Parent closes its one-use input after the complete request.
    if stream.read(1):
        raise ValueError("additional keeper input refused")
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate keeper field")
            value[key] = item
        return value
    return validate_request(json.loads(raw.decode("ascii"), object_pairs_hook=unique))


def emit(stream, message):
    raw = json.dumps(message, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    if len(raw) > MAX_FRAME:
        raise ValueError("keeper response exceeds bound")
    try:
        stream.write(raw)
        stream.flush()
        return True
    except (BrokenPipeError, OSError, ValueError):
        return False  # Agent death must not close management handles.


class Native:
    def __init__(self):
        if os.name != "nt":
            raise OSError("Windows job handles required")
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        H, D, B, P = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.c_void_p
        signatures = {
            "GetCurrentProcess": ([], H), "GetProcessId": ([H], D),
            "GetProcessTimes": ([H, P, P, P, P], B),
            "IsProcessInJob": ([H, H, P], B),
            "QueryInformationJobObject": ([H, ctypes.c_int, P, D, P], B),
            "CloseHandle": ([H], B),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(self.api, name); fn.argtypes = args; fn.restype = result

    def process(self, handle):
        pid = self.api.GetProcessId(handle)
        if not pid:
            raise ctypes.WinError(ctypes.get_last_error())
        values = [wintypes.FILETIME() for _ in range(4)]
        if not self.api.GetProcessTimes(handle, *(ctypes.byref(value) for value in values)):
            raise ctypes.WinError(ctypes.get_last_error())
        created = values[0].dwHighDateTime << 32 | values[0].dwLowDateTime
        return {"pid": int(pid), "created": str(created)}

    def own_identity(self):
        return self.process(self.api.GetCurrentProcess())

    def member(self, process, job):
        member = wintypes.BOOL()
        if not self.api.IsProcessInJob(process, job, ctypes.byref(member)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(member.value)

    def active_count(self, job):
        class Accounting(ctypes.Structure):
            _fields_ = [("times", ctypes.c_longlong * 4), ("faults", wintypes.DWORD),
                        ("total", wintypes.DWORD), ("active", wintypes.DWORD), ("terminated", wintypes.DWORD)]
        info = Accounting()
        if not self.api.QueryInformationJobObject(job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(info.active)

    def close(self, handle):
        if not self.api.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def retain(request, native, output, sleep=time.sleep):
    request = validate_request(request)
    job = decimal_uint64(request["job_handle"], positive=True)
    process = decimal_uint64(request["process_handle"], positive=True)
    identity = native.own_identity()
    common = {"protocol": PROTOCOL, "execution_id": request["execution_id"],
              "keeper_pid": identity["pid"], "keeper_created": identity["created"],
              "root_pid": request["root_pid"], "root_created": request["root_created"]}
    try:
        if identity != {"pid": request["keeper_pid"], "created": request["keeper_created"]}:
            raise ValueError("keeper process identity mismatch")
        if native.process(process) != {"pid": request["root_pid"], "created": request["root_created"]}:
            raise ValueError("original process identity mismatch")
        if not native.member(process, job) or native.member(-1, job):
            raise ValueError("original membership or keeper separation mismatch")
        if native.active_count(job) < 1:
            raise ValueError("no assigned suspended command to retain")
        # After this proof, parent/pipe failure is irrelevant to handle lifetime.
        emit(output, {**common, "state": "ready"})
        warned = False
        while True:
            try:
                active = native.active_count(job)
            except OSError:
                if not warned:
                    emit(output, {**common, "state": "query_unavailable"})
                    warned = True
                sleep(.25)
                continue  # Unknown never becomes zero, nor closes the handles.
            if active == 0:
                emit(output, {**common, "state": "complete", "active_count": 0})
                return 0
            sleep(.1)
    finally:
        # Only a rejected bootstrap or proven empty tree reaches here normally.
        # An external kill is not recoverable by a process-local keeper.
        try:
            native.close(process)
        finally:
            native.close(job)


def main():
    native = Native()
    identity = native.own_identity()
    emit(sys.stdout, {"protocol": PROTOCOL, "state": "hello",
                      "keeper_pid": identity["pid"], "keeper_created": identity["created"]})
    request = read_frame(sys.stdin.buffer)
    return retain(request, native, sys.stdout)


if __name__ == "__main__":
    try:
        code = main()
    except (OSError, ValueError, UnicodeError, TypeError) as error:
        emit(sys.stdout, {"protocol": PROTOCOL, "state": "bootstrap_error", "error": type(error).__name__})
        code = 2
    raise SystemExit(code)
