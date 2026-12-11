from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import hmac
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from .config import SAFE_RUN_DIR

_ERROR_ACCESS_DENIED = 5
_ERROR_ALREADY_EXISTS = 183
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_CREATE_NO_WINDOW = 0x08000000
DEFAULT_MUTEX_NAME = r"Local\ZapretManager_SingleInstance_v1"

_K32 = None


def _kernel32():
    global _K32
    if _K32 is None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
        k32.GetFileAttributesW.restype = wintypes.DWORD
        _K32 = k32
    return _K32


def _is_admin_process() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _is_reparse_point(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    try:
        attrs = int(_kernel32().GetFileAttributesW(str(path)))
        if attrs != _INVALID_FILE_ATTRIBUTES and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
            return True
    except Exception:
        pass
    return False


def _has_unsafe_reparse(path: Path) -> bool:
    for p in (path, path.parent):
        if p.exists() and _is_reparse_point(p):
            return True
    return False


def _ensure_run_dir_acl(run_dir: Path) -> None:
    if not _is_admin_process() or _is_reparse_point(run_dir):
        return
    icacls = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe"
    try:
        subprocess.run(
            [
                str(icacls),
                str(run_dir),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-545:(OI)(CI)RX",
            ],
            capture_output=True,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def _default_state_file() -> Path:
    if _is_admin_process():
        return SAFE_RUN_DIR / "instance.json"
    base = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir()))
    return base / "Zapret2Manager" / "run" / "instance.json"


DEFAULT_STATE_FILE = _default_state_file()


class SingleInstanceGuard:
    """Ensures a single GUI instance via Win32 mutex and wakes it over loopback TCP."""

    def __init__(
        self,
        mutex_name: str = DEFAULT_MUTEX_NAME,
        state_file: Optional[Path] = None,
    ) -> None:
        self.mutex_name = mutex_name
        self._custom_state_file = state_file is not None
        self.state_file = state_file if state_file is not None else _default_state_file()
        self._mutex_handle: Optional[int] = None
        self._sock: Optional[socket.socket] = None
        self._stop_ev = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._token = ""

    def acquire(self, wait_sec: float = 0.0) -> bool:
        k32 = _kernel32()
        deadline = time.monotonic() + max(0.0, float(wait_sec))
        while True:
            ctypes.set_last_error(0)
            handle = k32.CreateMutexW(None, False, self.mutex_name)
            err = ctypes.get_last_error()
            if not handle:
                if err == _ERROR_ACCESS_DENIED and time.monotonic() < deadline:
                    time.sleep(0.15)
                    continue
                return False
            if err != _ERROR_ALREADY_EXISTS:
                self._mutex_handle = int(handle)
                return True
            k32.CloseHandle(handle)
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.15)

    def start_listener(self, on_wake: Callable[[], None]) -> bool:
        if self._sock is not None:
            return True
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sock.listen(4)
            sock.settimeout(0.5)
            port = int(sock.getsockname()[1])
        except OSError:
            return False

        self._token = os.urandom(16).hex()
        self._sock = sock
        self._stop_ev.clear()

        try:
            if not _has_unsafe_reparse(self.state_file):
                self.state_file.parent.mkdir(parents=True, exist_ok=True)
                if not self._custom_state_file and _is_admin_process():
                    _ensure_run_dir_acl(self.state_file.parent)
                if not _has_unsafe_reparse(self.state_file):
                    fd, tmp_name = tempfile.mkstemp(
                        prefix=".inst_",
                        suffix=".tmp",
                        dir=str(self.state_file.parent),
                    )
                    try:
                        with os.fdopen(fd, "w", encoding="utf-8") as fp:
                            fp.write(json.dumps({"port": port, "token": self._token, "pid": os.getpid()}))
                        os.replace(tmp_name, self.state_file)
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
        except OSError:
            pass

        def _serve() -> None:
            while not self._stop_ev.is_set():
                try:
                    conn, _addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        conn.settimeout(1.0)
                        data = conn.recv(256).decode("utf-8", errors="ignore").strip()
                    except OSError:
                        continue
                    if data.startswith("WAKE "):
                        tok = data[5:].strip()
                        if self._token and hmac.compare_digest(tok, self._token):
                            try:
                                on_wake()
                            except Exception:
                                pass

        self._thread = threading.Thread(target=_serve, daemon=True)
        self._thread.start()
        return True

    def notify_existing(self, retries: int = 6, delay: float = 0.25) -> bool:
        candidates = [self.state_file]
        if not self._custom_state_file:
            elevated_state = SAFE_RUN_DIR / "instance.json"
            if elevated_state != self.state_file:
                candidates.insert(0, elevated_state)
        for _ in range(max(1, retries)):
            for cand in candidates:
                if cand.is_file() and not _has_unsafe_reparse(cand):
                    try:
                        info = json.loads(cand.read_text(encoding="utf-8"))
                        port = int(info.get("port", 0))
                        token = str(info.get("token", "")).strip()
                        if 1 <= port <= 65535 and token:
                            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as conn:
                                conn.sendall(f"WAKE {token}\n".encode("utf-8"))
                            return True
                    except (OSError, ValueError, TypeError, json.JSONDecodeError):
                        pass
            time.sleep(delay)
        return False

    def release(self) -> None:
        self._stop_ev.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._thread = None

        if self.state_file.is_file() and not _has_unsafe_reparse(self.state_file):
            try:
                info = json.loads(self.state_file.read_text(encoding="utf-8"))
                if int(info.get("pid", -1)) == os.getpid():
                    self.state_file.unlink()
            except Exception:
                pass

        if self._mutex_handle is not None:
            try:
                _kernel32().CloseHandle(self._mutex_handle)
            except Exception:
                pass
            self._mutex_handle = None
