from __future__ import annotations

import ctypes
import hmac
import json
import os
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Optional

_ERROR_ACCESS_DENIED = 5
_ERROR_ALREADY_EXISTS = 183
DEFAULT_MUTEX_NAME = r"Local\ZapretManager_SingleInstance_v1"
DEFAULT_STATE_FILE = Path(tempfile.gettempdir()) / "ZapretManager_instance.json"


def _kernel32():
    return ctypes.WinDLL("kernel32", use_last_error=True)


class SingleInstanceGuard:
    """Ensures a single GUI instance via Win32 mutex and wakes it over loopback TCP."""

    def __init__(
        self,
        mutex_name: str = DEFAULT_MUTEX_NAME,
        state_file: Path = DEFAULT_STATE_FILE,
    ) -> None:
        self.mutex_name = mutex_name
        self.state_file = state_file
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
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(
                json.dumps({"port": port, "token": self._token, "pid": os.getpid()}),
                encoding="utf-8",
            )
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
        for _ in range(max(1, retries)):
            if self.state_file.is_file():
                try:
                    info = json.loads(self.state_file.read_text(encoding="utf-8"))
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

        if self.state_file.is_file():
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
