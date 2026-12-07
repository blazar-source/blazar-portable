"""Small file primitives shared by installers. Never print credential contents."""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
from functools import lru_cache


class InstallError(Exception):
    def __init__(self, code, message, **details):
        super().__init__(message)
        self.code, self.message, self.details = code, message, details

    def as_dict(self):
        return {"ok": False, "code": self.code, "message": self.message, **self.details}


def no_links(path):
    path = Path(path)
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise InstallError("LINK_DENIED", "Symlink/junction в пути не допускается.")


def absolute_path(value):
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise InstallError("ABSOLUTE_PATH_REQUIRED", "Нужен полный путь без .. и подстановок.")
    no_links(path)
    return path


def is_inside(path, root):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("nLength", ctypes.c_uint32), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", ctypes.c_int)]


@lru_cache(maxsize=1)
def _windows_api():
    adv, kernel = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    P, D, B, W = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p
    declarations = {
        (kernel, "GetCurrentProcess"): ([], P), (kernel, "CloseHandle"): ([P], B),
        (kernel, "LocalFree"): ([P], P),
        (kernel, "CreateFileW"): ([W, D, D, ctypes.POINTER(_SecurityAttributes), D, D, P], P),
        (kernel, "CreateDirectoryW"): ([W, ctypes.POINTER(_SecurityAttributes)], B),
        (adv, "OpenProcessToken"): ([P, D, ctypes.POINTER(P)], B),
        (adv, "GetTokenInformation"): ([P, D, P, D, ctypes.POINTER(D)], B),
        (adv, "ConvertSidToStringSidW"): ([P, ctypes.POINTER(P)], B),
        (adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW"): ([W, D, ctypes.POINTER(P), ctypes.POINTER(D)], B),
        (adv, "GetSecurityDescriptorDacl"): ([P, ctypes.POINTER(B), ctypes.POINTER(P), ctypes.POINTER(B)], B),
        (adv, "SetNamedSecurityInfoW"): ([W, D, D, P, P, P, P], D),
        (adv, "GetSecurityInfo"): ([P, D, D, ctypes.POINTER(P), ctypes.POINTER(P), ctypes.POINTER(P), ctypes.POINTER(P), ctypes.POINTER(P)], D),
        (adv, "GetAclInformation"): ([P, P, D, D], B),
        (adv, "GetAce"): ([P, D, ctypes.POINTER(P)], B),
        (adv, "IsValidSid"): ([P], B), (adv, "GetLengthSid"): ([P], D),
    }
    for (library, name), (arguments, result) in declarations.items():
        method = getattr(library, name); method.argtypes = arguments; method.restype = result
    return adv, kernel


def _sid_text(pointer):
    adv, kernel = _windows_api()
    string = ctypes.c_void_p()
    if not adv.IsValidSid(pointer) or not adv.ConvertSidToStringSidW(pointer, ctypes.byref(string)):
        raise InstallError("PRIVATE_ACL_FAILED", "Не удалось проверить SID владельца.")
    try:
        return ctypes.wstring_at(string)
    finally:
        kernel.LocalFree(string)


def _current_sid():
    adv, kernel = _windows_api()
    token, needed = ctypes.c_void_p(), ctypes.c_uint32()
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise InstallError("PRIVATE_ACL_FAILED", "Не удалось открыть информацию текущего пользователя.")
    try:
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if needed.value < ctypes.sizeof(ctypes.c_void_p) or needed.value > 65536:
            raise InstallError("PRIVATE_ACL_FAILED", "Не удалось определить размер информации пользователя.")
        buffer = ctypes.create_string_buffer(needed.value)
        if not adv.GetTokenInformation(token, 1, buffer, len(buffer), ctypes.byref(needed)):
            raise InstallError("PRIVATE_ACL_FAILED", "Не удалось определить SID текущего пользователя.")
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents
        return _sid_text(sid)
    finally:
        kernel.CloseHandle(token)


@contextlib.contextmanager
def _private_descriptor(directory=False):
    adv, kernel = _windows_api()
    descriptor = ctypes.c_void_p()
    inheritance = "OICI" if directory else ""
    sid = _current_sid()
    # Elevated tokens can default new objects to the Administrators group.
    # Set the exact owner at creation as well as a protected owner/SYSTEM DACL.
    sddl = f"O:{sid}D:P(A;{inheritance};FA;;;{sid})(A;{inheritance};FA;;;SY)"
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
        raise InstallError("PRIVATE_ACL_FAILED", "Не удалось подготовить закрытый ACL.")
    try:
        yield descriptor
    finally:
        kernel.LocalFree(descriptor)


# ctypes caches POINTER(Structure) types for the lifetime of CPython.
# Define these types once, not once per ACL check in the native host/guard.
class _AclSize(ctypes.Structure):
    _fields_ = [("AceCount", ctypes.c_uint32), ("AclBytesInUse", ctypes.c_uint32), ("AclBytesFree", ctypes.c_uint32)]


class _AceHeader(ctypes.Structure):
    _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", ctypes.c_uint16)]


_ACE_HEADER_POINTER = ctypes.POINTER(_AceHeader)


def _assert_private_handle(handle):
    """Check the opened object, not a path that could be swapped. Reject non-ACL filesystems."""
    adv, kernel = _windows_api()
    descriptor, acl, owner = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    code = adv.GetSecurityInfo(handle, 1, 5, ctypes.byref(owner), None, ctypes.byref(acl), None, ctypes.byref(descriptor))
    if code or not acl.value or not owner.value:
        if descriptor.value: kernel.LocalFree(descriptor)
        raise InstallError("FILE_NOT_PRIVATE", "Не удалось подтвердить закрытый ACL файла. Используй файловую систему и папку с поддержкой прав Windows.")
    try:
        permitted = {_current_sid(), "S-1-5-18"}
        if _sid_text(owner) not in permitted:
            raise InstallError("FILE_NOT_PRIVATE", "Файл принадлежит другому пользователю, который может изменить его права. Используй свою приватную папку.")
        size = _AclSize()
        if not adv.GetAclInformation(acl, ctypes.byref(size), ctypes.sizeof(size), 2) or size.AceCount > 1000:
            raise InstallError("FILE_NOT_PRIVATE", "ACL файла не удалось проверить.")
        for index in range(size.AceCount):
            ace = ctypes.c_void_p()
            if not adv.GetAce(acl, index, ctypes.byref(ace)):
                raise InstallError("FILE_NOT_PRIVATE", "ACL файла не удалось проверить.")
            header = ctypes.cast(ace, _ACE_HEADER_POINTER).contents
            if header.AceType == 1:  # A deny entry never grants access.
                continue
            if header.AceType != 0 or header.AceSize < 12:
                raise InstallError("FILE_NOT_PRIVATE", "Неизвестное разрешение в ACL файла; доступ не подтверждён.")
            sid = ctypes.c_void_p(ace.value + 8)
            if not adv.IsValidSid(sid) or 8 + adv.GetLengthSid(sid) > header.AceSize or _sid_text(sid) not in permitted:
                raise InstallError("FILE_NOT_PRIVATE", "Файл доступен другим субъектам. Передавай токен в заранее защищённую папку; не импортируй общий файл.")
    finally:
        kernel.LocalFree(descriptor)


def _windows_file_fd(path, create):
    import msvcrt
    _, kernel = _windows_api()
    handle = None
    try:
        if create:
            with _private_descriptor() as descriptor:
                attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
                handle = kernel.CreateFileW(str(path), 0xC0000000, 0, ctypes.byref(attributes), 1, 128, None)
        else:
            # Read only + OPEN_REPARSE_POINT; shared read, no concurrent write/delete.
            handle = kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200080, None)
        if handle == ctypes.c_void_p(-1).value or handle is None:
            code = ctypes.get_last_error(); handle = None
            if create and code in {80, 183}:
                raise InstallError("FILE_EXISTS", "Файл уже существует и не перезаписывается.")
            raise InstallError("FILE_OPEN_FAILED", "Не удалось открыть приватный файл выбранным способом.")
        _assert_private_handle(handle)  # Also proves ACL support before first secret byte.
        flags = (os.O_WRONLY if create else os.O_RDONLY) | getattr(os, "O_BINARY", 0)
        fd = msvcrt.open_osfhandle(handle, flags)
        handle = None  # Descriptor now owns the handle; fd close releases it.
        return fd
    finally:
        if handle is not None: kernel.CloseHandle(handle)


def private_staging(parent, prefix):
    """Create one private new stage, with the Windows DACL present at creation."""
    parent = absolute_path(parent)
    if os.name != "nt":
        return Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    _, kernel = _windows_api()
    for _ in range(16):
        stage = parent / (prefix + secrets.token_hex(12))
        with _private_descriptor(directory=True) as descriptor:
            attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
            created = kernel.CreateDirectoryW(str(stage), ctypes.byref(attributes))
        if not created:
            if ctypes.get_last_error() in {80, 183}:
                continue  # Never reuse or change permissions of an existing directory.
            raise InstallError("STAGING_CREATE_FAILED", "Не удалось создать новый приватный каталог установки.")
        # READ_CONTROL, no sharing; directory + open-reparse flags. No contents yet.
        handle = kernel.CreateFileW(str(stage), 0x00020000, 0, None, 3, 0x02200000, None)
        if handle == ctypes.c_void_p(-1).value or handle is None:
            raise InstallError("PRIVATE_ACL_FAILED", "Не удалось подтвердить права нового пустого каталога.", staging=str(stage))
        try:
            _assert_private_handle(handle)
        finally:
            kernel.CloseHandle(handle)
        return stage
    raise InstallError("STAGING_COLLISION", "Не удалось выбрать новое имя приватного каталога; чужие каталоги не изменены.")


def private_permissions(path, directory=False):
    path = Path(path); no_links(path)
    if os.name != "nt":
        os.chmod(path, 0o700 if directory else 0o600)
        return
    adv, _ = _windows_api()
    with _private_descriptor(directory) as descriptor:
        present, defaulted, acl = ctypes.c_int(), ctypes.c_int(), ctypes.c_void_p()
        if not adv.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(acl), ctypes.byref(defaulted)) or not present.value:
            raise InstallError("PRIVATE_ACL_FAILED", "Не удалось прочитать подготовленный ACL.")
        if adv.SetNamedSecurityInfoW(str(path), 1, 0x80000004, None, None, acl, None) != 0:
            raise InstallError("PRIVATE_ACL_FAILED", "Не удалось ограничить ACL каталога/файла.")


def private_new_file(path, data):
    path = absolute_path(path)
    if not path.parent.is_dir():
        raise InstallError("PARENT_MISSING", "Сначала создай отдельную приватную папку назначения.")
    try:
        fd = _windows_file_fd(path, True) if os.name == "nt" else os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise InstallError("FILE_EXISTS", "Файл уже существует и не будет перезаписан.") from None
    written = False
    try:
        # Windows receives its DACL in CREATE_NEW itself; no inherited-ACL window.
        if os.name != "nt": private_permissions(path)
        with os.fdopen(fd, "wb") as stream:
            fd = None
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        written = True
    finally:
        if fd is not None:
            os.close(fd)
        if not written:
            # Only the exact new file created here; no recursive deletion.
            with contextlib.suppress(OSError):
                path.unlink()
    return path


def read_regular(path, limit=65536, private=False):
    path = absolute_path(path)
    # Reject special files after opening without ever waiting for a FIFO writer.
    fd = _windows_file_fd(path, False) if private and os.name == "nt" else os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise InstallError("REGULAR_FILE_REQUIRED", "Ожидается обычный файл, не ссылка или устройство.")
        if private and (info.st_nlink != 1 or (os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077))):
            raise InstallError("FILE_NOT_PRIVATE", "Нужен принадлежащий текущему пользователю приватный файл без дополнительных hardlink-ссылок. Права и владелец автоматически не меняются.")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise InstallError("FILE_TOO_LARGE", "Размер файла превышает ожидаемый предел.")
    return data


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


@contextlib.contextmanager
def exclusive_lock(path):
    path = absolute_path(path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise InstallError("LOCKED", "Операция уже заблокирована другим запуском. Не удаляй блокировку, пока не убедишься, что он завершён.") from None
    try:
        os.close(fd)
        yield
    finally:
        with contextlib.suppress(OSError):
            path.unlink()


def atomic_json(path, value, expected_sha256):
    path = absolute_path(path)
    current = read_regular(path)
    if hashlib.sha256(current).hexdigest() != expected_sha256:
        raise InstallError("CONCURRENT_CHANGE", "Файл изменился параллельно; чужие изменения не перезаписаны.")
    # Create the exact new replacement with a private descriptor from the start.
    # chmod/DACL-only on mkstemp would keep the elevated token's default owner.
    temporary = path.with_name(f".{path.name}-{secrets.token_hex(16)}.tmp")
    private_new_file(temporary, json_bytes(value))
    try:
        # Check once more immediately before publishing. Cooperative writers also hold a lock.
        if hashlib.sha256(read_regular(path)).hexdigest() != expected_sha256:
            raise InstallError("CONCURRENT_CHANGE", "Файл изменился параллельно; чужие изменения не перезаписаны.")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            with contextlib.suppress(OSError):
                temporary.unlink()


def installed_target(value, component=None):
    target = absolute_path(value)
    if target == Path(target.anchor) or target == Path.home() or not target.is_dir():
        raise InstallError("INVALID_TARGET", "Нужен отдельный каталог существующей установки BLAZAR.")
    try:
        metadata = json.loads(read_regular(target / "installation.json"))
    except (OSError, ValueError):
        raise InstallError("NOT_AN_INSTALLATION", "В целевом каталоге нет корректной installation.json. Произвольный каталог не изменяется.") from None
    if not isinstance(metadata, dict) or type(metadata.get("schema_version")) is not int or metadata.get("schema_version") != 1 or not isinstance(metadata.get("component"), str) or metadata.get("component") not in {"server", "agent"}:
        raise InstallError("NOT_AN_INSTALLATION", "Неизвестный формат установки.")
    if component is not None and metadata["component"] != component:
        raise InstallError("WRONG_COMPONENT", "Это каталог другого компонента BLAZAR.")
    return target, metadata


def cli_error(error):
    if isinstance(error, InstallError):
        print(json.dumps(error.as_dict(), ensure_ascii=False))
    else:
        # Do not print subprocess output, token contents or untrusted exception text.
        print(json.dumps({"ok": False, "code": "OPERATION_FAILED", "message": "Операция не завершена. Рабочие службы не перезапускались."}, ensure_ascii=False))
    return 1
