"""Visible console front end for the existing WinPTY/ConPTY session.

Only its own new Windows console is read. The two inherited anonymous pipes
carry terminal input/output, not a second shell or a management API.
Local input is never written to a log. The application in ConPTY controls echo
(e.g. OpenSSH password input). This is not a screen/keyboard capture hook.
"""
from __future__ import annotations

import codecs
import ctypes
from ctypes import wintypes as W
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time


def _read_exact(stream, count):
    data = bytearray()
    while len(data) < count:
        chunk = stream.read(count - len(data))
        if not chunk:
            raise EOFError("console closed")
        data.extend(chunk)
    return bytes(data)


class VisibleConsole:
    """One ordinary console window, connected to the same existing PTY."""

    def __init__(self, session_id):
        if os.name != "nt":
            raise OSError("visible Windows console requires Windows")
        argv = ([sys.executable, "--shared-terminal-console", session_id]
                if getattr(sys, "frozen", False)
                else [sys.executable, "-I", "-B", str(Path(__file__).resolve()), session_id])
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_CONSOLE, bufsize=0,
        )
        self.ready = threading.Event()
        self.size = None
        self.closed = threading.Event()
        def handshake():
            try:
                header = _read_exact(self.proc.stdout, 5)
                marker, cols, rows = struct.unpack("<BHH", header)
                if marker == 1 and 20 <= cols <= 1000 and 5 <= rows <= 500:
                    self.size = (cols, rows)
            except (OSError, ValueError, EOFError):
                pass
            finally:
                self.ready.set()
        thread = threading.Thread(target=handshake, daemon=True)
        thread.start()
        if not self.ready.wait(6) or not self.size:
            self.close()
            raise OSError("visible console unavailable in current Windows desktop session")
        self.cols, self.rows = self.size

    def is_open(self):
        return not self.closed.is_set() and self.proc.poll() is None

    def attach(self, session, *, replay=True):
        # The same ring buffer that terminal_output already reads. No extra log.
        # Drain the local console and the PTY independently, so neither blocks
        # the Agent HTTP request thread.
        self.session = session
        # Never replay historical terminal queries into a new console: the
        # viewer may answer them and feed stale DA/DSR replies into the shell.
        # Existing MCP output history remains available at its original cursor.
        with session.lock:
            offset = 0 if replay else session.base + len(session.buffer)
        threading.Thread(target=self._local_input, daemon=True).start()
        threading.Thread(target=self._display, args=(offset, not replay), daemon=True).start()

    def _local_input(self):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while self.is_open() and self.session.alive:
                data = self.proc.stdout.read(4096)
                if not data:
                    break
                text = decoder.decode(data)
                if text:
                    # Deliberately not session_input(): local keystrokes,
                    # including password bytes, never enter the MCP/audit path.
                    self.session.write(text)
        except Exception:
            # Never emit an exception from the local-input path: its message
            # could include the input passed into the native PTY implementation.
            pass
        finally:
            self.close()

    def _display(self, offset, reattached):
        try:
            if reattached:
                self.proc.stdin.write(b"[BLAZAR] Reattached. Press Enter to refresh the prompt.\r\n")
            while self.is_open():
                with self.session.lock:
                    start = max(0, offset - self.session.base)
                    data = bytes(self.session.buffer[start:start + 65536])
                    offset = self.session.base + start + len(data)
                    alive = self.session.alive
                if data:
                    view = memoryview(data)
                    while view and self.is_open():
                        count = self.proc.stdin.write(view)
                        if not count:
                            raise OSError("console pipe closed")
                        view = view[count:]
                elif not alive:
                    break
                else:
                    time.sleep(0.03)
        except (OSError, ValueError):
            pass
        finally:
            self.close()

    def close(self):
        # Closing the viewer does not close its live PTY. terminal_start can
        # show it again using the same session_id.
        if self.closed.is_set():
            return
        self.closed.set()
        try:
            if self.proc.poll() is None:
                self.proc.terminate()  # only our retained child process
                self.proc.wait(timeout=3)
        except (OSError, subprocess.SubprocessError):
            pass
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass


def _console_main():
    """Run inside a newly allocated console, not the Agent's desktop input."""
    import msvcrt

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
    k.CreateFileW.restype = W.HANDLE
    k.GetConsoleMode.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
    k.GetConsoleMode.restype = W.BOOL
    k.SetConsoleMode.argtypes = [W.HANDLE, W.DWORD]
    k.SetConsoleMode.restype = W.BOOL
    k.ReadConsoleW.argtypes = [W.HANDLE, W.LPVOID, W.DWORD, ctypes.POINTER(W.DWORD), W.LPVOID]
    k.ReadConsoleW.restype = W.BOOL
    k.WriteConsoleW.argtypes = [W.HANDLE, W.LPCVOID, W.DWORD, ctypes.POINTER(W.DWORD), W.LPVOID]
    k.WriteConsoleW.restype = W.BOOL
    k.CloseHandle.argtypes = [W.HANDLE]
    k.SetConsoleTitleW.argtypes = [W.LPCWSTR]

    class Coord(ctypes.Structure):
        _fields_ = [("x", ctypes.c_short), ("y", ctypes.c_short)]

    class Rect(ctypes.Structure):
        _fields_ = [(key, ctypes.c_short) for key in ("left", "top", "right", "bottom")]

    class Info(ctypes.Structure):
        _fields_ = [("size", Coord), ("cursor", Coord), ("attributes", W.WORD),
                    ("window", Rect), ("maximum", Coord)]

    k.GetConsoleScreenBufferInfo.argtypes = [W.HANDLE, ctypes.POINTER(Info)]
    k.GetConsoleScreenBufferInfo.restype = W.BOOL
    invalid = ctypes.c_void_p(-1).value

    def check(value):
        if not value:
            raise ctypes.WinError(ctypes.get_last_error())
        return value

    hin = k.CreateFileW("CONIN$", 0xC0000000, 3, None, 3, 0, None)
    hout = k.CreateFileW("CONOUT$", 0xC0000000, 3, None, 3, 0, None)
    if hin in (None, invalid) or hout in (None, invalid):
        raise OSError("new console unavailable")
    old_in, old_out = W.DWORD(), W.DWORD()
    check(k.GetConsoleMode(hin, ctypes.byref(old_in)))
    check(k.GetConsoleMode(hout, ctypes.byref(old_out)))
    # Native VT input, no local echo or line editing; Ctrl+C is input data.
    check(k.SetConsoleMode(hin, 0x0080 | 0x0200))
    check(k.SetConsoleMode(hout, 0x0001 | 0x0002 | 0x0004 | 0x0008))
    info = Info()
    check(k.GetConsoleScreenBufferInfo(hout, ctypes.byref(info)))
    cols = info.window.right - info.window.left + 1
    rows = info.window.bottom - info.window.top + 1
    k.SetConsoleTitleW("BLAZAR Terminal " + sys.argv[1][:8])
    msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    upstream = sys.stdout.buffer
    upstream.write(struct.pack("<BHH", 1, cols, rows))
    upstream.flush()

    def show(text):
        raw = text.encode("utf-16-le", "replace")
        if not raw:
            return
        buf = ctypes.create_string_buffer(raw)
        offset = 0
        while offset < len(raw):
            written = W.DWORD()
            check(k.WriteConsoleW(hout, ctypes.byref(buf, offset), (len(raw)-offset)//2,
                                 ctypes.byref(written), None))
            if not written.value:
                raise OSError("console output stopped")
            offset += written.value * 2

    def display():
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while True:
                chunk = sys.stdin.buffer.read1(65536)
                if not chunk:
                    show(decoder.decode(b"", final=True))
                    break
                show(decoder.decode(chunk))
        except (OSError, ValueError):
            pass
        finally:
            # The parent closed the private output pipe. Do not leave an
            # orphaned console blocked in ReadConsoleW.
            os._exit(0)

    threading.Thread(target=display, daemon=True).start()
    decoder = codecs.getincrementaldecoder("utf-16-le")("replace")
    try:
        while True:
            buf = ctypes.create_string_buffer(4096)
            count = W.DWORD()
            check(k.ReadConsoleW(hin, buf, 2048, ctypes.byref(count), None))
            if not count.value:
                continue
            text = decoder.decode(buf.raw[:count.value*2])
            if text:
                upstream.write(text.encode("utf-8"))
                upstream.flush()
    finally:
        k.SetConsoleMode(hin, old_in.value)
        k.SetConsoleMode(hout, old_out.value)
        k.CloseHandle(hin)
        k.CloseHandle(hout)


if __name__ == "__main__":
    try:
        _console_main()
    except (OSError, ValueError, EOFError):
        # Error details may contain console content; only the parent receives
        # a fixed startup/closed error. No logging from the input process.
        raise SystemExit(1)
