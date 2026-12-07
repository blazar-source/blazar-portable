"""OS process identity and race-safe termination; no process-name kills."""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import signal


class OwnershipError(ValueError):
    pass


def _windows_api():
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    P, D, B = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
    for name, args, result in (
        ('OpenProcess', [D, B, D], P),
        ('CloseHandle', [P], B),
        ('QueryFullProcessImageNameW', [P, D, ctypes.c_wchar_p, ctypes.POINTER(D)], B),
        ('GetProcessTimes', [P, P, P, P, P], B),
        ('WaitForSingleObject', [P, D], D),
        ('TerminateProcess', [P, D], B),
    ):
        fn = getattr(kernel, name)
        fn.argtypes, fn.restype = args, result
    return kernel


@contextmanager
def _windows_handle(pid, terminate=False):
    kernel = _windows_api()
    handle = kernel.OpenProcess(0x1000 | 0x100000 | (1 if terminate else 0), False, pid)
    if not handle:
        if ctypes.get_last_error() == 87:  # nonexistent PID, not access denied
            yield kernel, None
            return
        raise OwnershipError('OWNERSHIP_UNCERTAIN')
    try:
        yield kernel, handle
    finally:
        kernel.CloseHandle(handle)


def _windows_identity(kernel, handle, pid):
    if kernel.WaitForSingleObject(handle, 0) == 0:
        return None
    path = ctypes.create_unicode_buffer(32768)
    size = ctypes.c_uint32(len(path))
    times = [ctypes.c_uint64() for _ in range(4)]
    if not kernel.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(size)) or not kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
        raise OwnershipError('OWNERSHIP_UNCERTAIN')
    return {'pid': pid, 'image': os.path.normcase(path.value),
            'started': str(times[0].value), 'boot': 'windows-filetime'}


def _linux_identity(pid):
    root = Path('/proc') / str(pid)
    try:
        raw = (root / 'stat').read_text()
        fields = raw[raw.rindex(')') + 2:].split()
        if fields[0] == 'Z':
            return None
        image = os.readlink(root / 'exe')
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        # Verify a stable snapshot across the executable lookup.
        after = (root / 'stat').read_text()
        if after[after.rindex(')') + 2:].split()[19] != fields[19]:
            raise OwnershipError('OWNERSHIP_UNCERTAIN')
        return {'pid': pid, 'image': image, 'started': fields[19], 'boot': boot}
    except FileNotFoundError:
        if root.exists():
            raise OwnershipError('OWNERSHIP_UNCERTAIN') from None
        return None


def process_identity(pid):
    if type(pid) is not int or pid <= 0:
        raise OwnershipError('OWNERSHIP_UNCERTAIN')
    if os.name == 'nt':
        with _windows_handle(pid) as (kernel, handle):
            return _windows_identity(kernel, handle, pid) if handle else None
    return _linux_identity(pid)


def terminate_owned(expected):
    """Keep the verified kernel handle/pidfd across verification and stop."""
    pid = expected['pid']
    if os.name == 'nt':
        with _windows_handle(pid, terminate=True) as (kernel, handle):
            if not handle:
                return
            actual = _windows_identity(kernel, handle, pid)
            if actual is None:
                return
            if actual != expected:
                raise OwnershipError('OWNERSHIP_UNCERTAIN')
            if not kernel.TerminateProcess(handle, 0) or kernel.WaitForSingleObject(handle, 5000) != 0:
                raise OwnershipError('STOP_NOT_CONFIRMED')
    else:
        # No PID-only kill fallback on older kernels/Python versions.
        if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
            raise OwnershipError('PIDFD_REQUIRED')
        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            return
        try:
            if process_identity(pid) != expected:
                raise OwnershipError('OWNERSHIP_UNCERTAIN')
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            import select
            if not select.select([fd], [], [], 5)[0]:
                raise OwnershipError('STOP_NOT_CONFIRMED')
        finally:
            os.close(fd)
