"""Windows DPAPI secret protection, NTFS ACL restriction, and secure file deletion."""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import getpass
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

DPAPI_PREFIX = "dpapi:"
CRYPTPROTECT_UI_FORBIDDEN = 0x1

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "raw",
        "uri",
        "link",
        "secret",
        "password",
        "private_key",
        "preshared_key",
        "pre_shared_key",
        "token",
        "auth",
        "uuid",
        "key",
        "wg_conf",
        "awg_conf",
        "ovpn_conf",
        "config",
        "subscription_url",
    }
)


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _get_win32_libs():
    if sys.platform != "win32":
        raise NotImplementedError("Windows DPAPI is only available on Windows")

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = ctypes.wintypes.BOOL

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.wintypes.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    return crypt32, kernel32


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, Any]:
    if not data:
        return _DATA_BLOB(0, None), None
    buf = ctypes.create_string_buffer(data, len(data))
    ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))
    return _DATA_BLOB(len(data), ptr), buf


def protect_bytes(data: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI (current user scope, no UI)."""
    if not data:
        return b""
    crypt32, kernel32 = _get_win32_libs()
    in_blob, _buf_ref = _make_blob(data)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def unprotect_bytes(blob: bytes) -> bytes:
    """Decrypt bytes previously encrypted with Windows DPAPI."""
    if not blob:
        return b""
    crypt32, kernel32 = _get_win32_libs()
    in_blob, _buf_ref = _make_blob(blob)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def protect_str(plaintext: str) -> str:
    """Encrypt a UTF-8 string and return 'dpapi:<base64>'. Empty string returns ''."""
    if not isinstance(plaintext, str):
        raise TypeError("plaintext must be str")
    if plaintext == "":
        return ""
    if plaintext.startswith(DPAPI_PREFIX):
        return plaintext
    encrypted = protect_bytes(plaintext.encode("utf-8"))
    return DPAPI_PREFIX + base64.b64encode(encrypted).decode("ascii")


def unprotect_str(value: str) -> str:
    """Decrypt a 'dpapi:<base64>' string, or return legacy plaintext as-is."""
    if not isinstance(value, str):
        raise TypeError("value must be str")
    if not value.startswith(DPAPI_PREFIX):
        return value
    payload_b64 = value[len(DPAPI_PREFIX) :]
    if not payload_b64:
        return ""
    try:
        blob = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid DPAPI base64 payload: {exc}") from exc
    decrypted = unprotect_bytes(blob)
    return decrypted.decode("utf-8")


def protect_json_secrets(data: Any) -> Any:
    """Return a deep copy of JSON-like data with sensitive string fields encrypted via DPAPI."""
    if isinstance(data, dict):
        result: dict[Any, Any] = {}
        for k, v in data.items():
            key_lower = k.lower() if isinstance(k, str) else ""
            if key_lower in SENSITIVE_KEYS and isinstance(v, str):
                result[k] = protect_str(v)
            else:
                result[k] = protect_json_secrets(v)
        return result
    if isinstance(data, list):
        return [protect_json_secrets(item) for item in data]
    if isinstance(data, tuple):
        return tuple(protect_json_secrets(item) for item in data)
    return data


def unprotect_json_secrets(data: Any) -> Any:
    """Return a deep copy of JSON-like data with DPAPI-encrypted sensitive fields decrypted."""
    if isinstance(data, dict):
        result: dict[Any, Any] = {}
        for k, v in data.items():
            key_lower = k.lower() if isinstance(k, str) else ""
            if key_lower in SENSITIVE_KEYS and isinstance(v, str):
                result[k] = unprotect_str(v)
            else:
                result[k] = unprotect_json_secrets(v)
        return result
    if isinstance(data, list):
        return [unprotect_json_secrets(item) for item in data]
    if isinstance(data, tuple):
        return tuple(unprotect_json_secrets(item) for item in data)
    return data


def _current_windows_user() -> str:
    user = (os.environ.get("USERNAME") or "").strip()
    domain = (os.environ.get("USERDOMAIN") or "").strip()
    if not user:
        try:
            user = getpass.getuser()
        except Exception:
            user = ""
    if domain and user and "\\" not in user:
        return f"{domain}\\{user}"
    return user


def _icacls_exe() -> str:
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    cand = sys_root / "System32" / "icacls.exe"
    return str(cand) if cand.is_file() else "icacls.exe"


def restrict_path_acl(path: Path) -> tuple[bool, str]:
    """Restrict NTFS ACL on a file or directory to SYSTEM and the current user only."""
    target = Path(path)
    if not target.exists():
        return False, f"Путь не найден: {target}"
    current_user = _current_windows_user()
    if not current_user:
        return False, "Не удалось определить текущего пользователя Windows."

    is_dir = target.is_dir()
    flags = "(OI)(CI)F" if is_dir else "F"
    cmd = [
        _icacls_exe(),
        str(target),
        "/inheritance:r",
        "/grant:r",
        f"*S-1-5-18:{flags}",
        f"{current_user}:{flags}",
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=creationflags,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"Ошибка запуска icacls: {exc}"

    output = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode == 0:
        return True, output or f"Права доступа ограничены: {target}"
    return False, output or f"icacls завершился с кодом {proc.returncode}"


def secure_delete_file(path: Optional[Path]) -> None:
    """Overwrite a file with zero bytes and unlink it. Safely ignores missing files."""
    if path is None:
        return
    target = Path(path)
    try:
        if not target.exists() or not target.is_file():
            return
        size = target.stat().st_size
        if size > 0:
            chunk_size = 65536
            zero_chunk = b"\x00" * min(size, chunk_size)
            with target.open("r+b") as fh:
                remaining = size
                while remaining > 0:
                    to_write = min(remaining, len(zero_chunk))
                    fh.write(zero_chunk[:to_write])
                    remaining -= to_write
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
    except FileNotFoundError:
        return
    except OSError:
        pass
    finally:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
