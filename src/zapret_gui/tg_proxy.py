from __future__ import annotations

import copy
import ctypes
import ctypes.wintypes as wintypes
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
import winreg
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import psutil

from . import backend as bk
from .config import _clamp_int, atomic_write_text, get_bundled_tg_proxy_exe

TG_GITHUB_API_LATEST = "https://api.github.com/repos/Flowseal/tg-ws-proxy/releases/latest"
TG_GITHUB_RELEASE_URL = "https://github.com/Flowseal/tg-ws-proxy/releases/tag/"

TG_APPDATA_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "TgWsProxy"
TG_CONFIG_FILE = TG_APPDATA_DIR / "config.json"
TG_LOG_FILE = TG_APPDATA_DIR / "proxy.log"
TG_RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
TG_RUN_REG_NAME = "TgWsProxy"

DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200


@dataclass
class TgProxyStatus:
    running: bool
    pids: list[int] = field(default_factory=list)
    exe_path: str = ""
    exe_exists: bool = False
    is_bundled: bool = False
    local_version: str = "?"
    host: str = "127.0.0.1"
    port: int = 1443
    port_open: bool = False
    autostart: bool = False
    stats_line: str = ""


@dataclass
class TgReleaseInfo:
    local_version: str
    remote_version: str
    update_available: bool
    release_url: str
    exe_url: str
    sha256: str = ""
    error: str = ""


def generate_secret() -> str:
    return os.urandom(16).hex()


def default_tg_config() -> dict[str, Any]:
    return {
        "host": "127.0.0.1",
        "port": 1443,
        "secret": generate_secret(),
        "dc_ip": ["2:149.154.167.220", "4:149.154.167.220"],
        "verbose": False,
        "autostart": False,
        "buf_kb": 256,
        "pool_size": 4,
        "log_max_mb": 5.0,
        "check_updates": True,
        "cfproxy": True,
        "h2": True,
        "cfproxy_user_domain_enabled": False,
        "cfproxy_user_domain": [],
        "cfproxy_worker_enabled": False,
        "cfproxy_worker_domain": [],
        "force_test_dc": False,
        "no_secure": False,
        "appearance": "auto",
        "language": "ru",
    }


def load_tg_config(config_path: Path = TG_CONFIG_FILE) -> dict[str, Any]:
    defaults = default_tg_config()
    if not config_path.is_file():
        return defaults
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return defaults
        merged = copy.deepcopy(raw)
        for k, v in defaults.items():
            merged.setdefault(k, v)
        merged["host"] = str(merged.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        merged["port"] = _clamp_int(merged.get("port"), 1443, 1, 65535)
        merged["buf_kb"] = _clamp_int(merged.get("buf_kb"), 256, 4, 65536)
        merged["pool_size"] = _clamp_int(merged.get("pool_size"), 4, 0, 1024)
        return merged
    except Exception:
        return defaults


def _validate_dc_ip_lines(dc_lines: list[str]) -> tuple[bool, list[str], str]:
    cleaned: list[str] = []
    for raw in dc_lines:
        item = raw.strip()
        if not item:
            continue
        if ":" not in item:
            return False, [], f"Неверный формат DC:IP ({item}). Ожидается например 4:149.154.167.220"
        dc_part, ip_part = item.split(":", 1)
        if not dc_part.isdigit() or int(dc_part) < 1 or int(dc_part) > 99:
            return False, [], f"Неверный номер DC в строке: {item}"
        try:
            socket.inet_pton(socket.AF_INET, ip_part.strip())
        except OSError:
            return False, [], f"Неверный IPv4 в строке DC:IP: {item}"
        cleaned.append(f"{int(dc_part)}:{ip_part.strip()}")
    return True, cleaned, ""


def is_valid_tg_host(host: str) -> bool:
    clean = (host or "").strip()
    if not clean:
        return False
    if clean.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def is_non_loopback_host(host: str) -> bool:
    clean = (host or "").strip()
    if not clean or clean.lower() == "localhost":
        return False
    try:
        return not ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def save_tg_config(cfg: dict[str, Any], config_path: Path = TG_CONFIG_FILE) -> tuple[bool, str]:
    host = str(cfg.get("host", "127.0.0.1")).strip()
    if not is_valid_tg_host(host):
        return False, "Некорректный IP/хост прокси (ожидается IPv4/IPv6 или localhost, например 127.0.0.1)."

    try:
        port = int(cfg.get("port", 1443))
    except (TypeError, ValueError):
        return False, "Порт должен быть целым числом от 1 до 65535."
    if not (1 <= port <= 65535):
        return False, "Порт должен быть в диапазоне 1–65535."

    secret = str(cfg.get("secret", "")).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32}", secret):
        return False, "Secret должен состоять ровно из 32 hex-символов (0-9, a-f)."

    dc_raw = cfg.get("dc_ip", [])
    if isinstance(dc_raw, str):
        dc_raw = dc_raw.splitlines()
    ok_dc, dc_cleaned, dc_err = _validate_dc_ip_lines(list(dc_raw))
    if not ok_dc:
        return False, dc_err

    try:
        buf_kb = max(4, int(cfg.get("buf_kb", 256)))
    except (TypeError, ValueError):
        return False, "Размер буфера (buf_kb) должен быть числом."
    try:
        pool_size = max(0, int(cfg.get("pool_size", 4)))
    except (TypeError, ValueError):
        return False, "Размер пула (pool_size) должен быть числом."

    existing = load_tg_config(config_path) if config_path.is_file() else default_tg_config()
    existing.update(cfg)
    existing["host"] = host
    existing["port"] = port
    existing["secret"] = secret
    existing["dc_ip"] = dc_cleaned
    existing["buf_kb"] = buf_kb
    existing["pool_size"] = pool_size

    try:
        atomic_write_text(
            config_path,
            json.dumps(existing, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return True, f"Конфигурация TG WS Proxy сохранена в {config_path}."
    except Exception as exc:
        return False, f"Не удалось сохранить config.json: {exc}"


def build_tg_proxy_url(cfg: dict[str, Any]) -> str:
    host = str(cfg.get("host") or "127.0.0.1").strip() or "127.0.0.1"
    if host in ("0.0.0.0", "::", "::0"):
        host = "127.0.0.1"
    port = _clamp_int(cfg.get("port"), 1443, 1, 65535)
    secret = str(cfg.get("secret") or "").strip()
    return f"tg://proxy?server={host}&port={port}&secret=dd{secret}"


def detect_engine(exe_path: str) -> str:
    from . import tg_lan

    return tg_lan.detect_tg_proxy_engine(exe_path)


def get_lan_proxy_url(cfg: dict[str, Any], lan_ip: Optional[str] = None) -> tuple[str, str]:
    from . import tg_lan

    return tg_lan.build_lan_tg_proxy_url(cfg, lan_ip=lan_ip)


def enable_lan_mode(
    cfg: dict[str, Any],
    config_path: Path = TG_CONFIG_FILE,
    exe_path: str = "",
    restart_if_running: bool = True,
    start_if_stopped: bool = False,
) -> tuple[bool, str]:
    from . import tg_lan

    updated = dict(cfg)
    updated["host"] = "0.0.0.0"
    ok_cfg, msg_cfg = save_tg_config(updated, config_path=config_path)
    if not ok_cfg:
        return False, msg_cfg
    port = _clamp_int(updated.get("port"), 1443, 1, 65535)
    ok_fw, msg_fw = tg_lan.ensure_tg_firewall_rule(port)

    restart_note = ""
    ok_restart = True
    if restart_if_running or start_if_stopped:
        pids_info = get_tg_pids()
        if pids_info and restart_if_running:
            running_exe = next((p_exe for _, p_exe in pids_info if p_exe), "")
            target_exe = exe_path or running_exe
            if target_exe and Path(target_exe).is_file():
                ok_restart, msg_r = restart_tg_proxy(target_exe)
                restart_note = f" {msg_r}"
            else:
                ok_restart = False
                restart_note = " Перезапустите TG WS Proxy вручную, чтобы применить 0.0.0.0."
        elif not pids_info and start_if_stopped:
            if exe_path and Path(exe_path).is_file():
                ok_restart, msg_s = start_tg_proxy(exe_path)
                restart_note = f" {msg_s}"
            else:
                ok_restart = False
                restart_note = " Запустите TG WS Proxy, чтобы применить 0.0.0.0."

    if ok_fw and ok_restart:
        return True, f"Раздача по Wi-Fi (0.0.0.0:{port}) включена. {msg_fw}{restart_note}"
    if not ok_fw:
        return False, f"Режим 0.0.0.0:{port} сохранён, но правило Брандмауэра не добавлено: {msg_fw}{restart_note}"
    return False, f"Режим 0.0.0.0:{port} сохранён, правило добавлено, но перезапуск не удался:{restart_note}"


def disable_lan_mode(
    cfg: dict[str, Any],
    config_path: Path = TG_CONFIG_FILE,
    exe_path: str = "",
    restart_if_running: bool = True,
) -> tuple[bool, str]:
    from . import tg_lan

    updated = dict(cfg)
    updated["host"] = "127.0.0.1"
    ok_cfg, msg_cfg = save_tg_config(updated, config_path=config_path)
    if not ok_cfg:
        return False, msg_cfg
    ok_fw, msg_fw = tg_lan.remove_tg_firewall_rule()

    restart_note = ""
    ok_restart = True
    if restart_if_running:
        pids_info = get_tg_pids()
        if pids_info:
            running_exe = next((p_exe for _, p_exe in pids_info if p_exe), "")
            target_exe = exe_path or running_exe
            if target_exe and Path(target_exe).is_file():
                ok_restart, msg_r = restart_tg_proxy(target_exe)
                restart_note = f" {msg_r}"
            else:
                ok_restart = False
                restart_note = " Перезапустите TG WS Proxy вручную, чтобы применить 127.0.0.1."

    if ok_fw and ok_restart:
        return True, f"Раздача по Wi-Fi отключена (127.0.0.1). {msg_fw}{restart_note}"
    if not ok_fw:
        return False, f"Режим 127.0.0.1 сохранён, но правило Брандмауэра не удалено: {msg_fw}{restart_note}"
    return False, f"Режим 127.0.0.1 сохранён, но перезапуск не удался:{restart_note}"


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", wintypes.LPVOID),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def _find_explorer_pid() -> int:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetShellWindow.argtypes = []
    user32.GetShellWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    hwnd = user32.GetShellWindow()
    if hwnd:
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value:
            return int(pid.value)

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if (proc.info.get("name") or "").lower() == "explorer.exe":
                return int(proc.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return 0


def _launch_unelevated(
    exe_path: str,
    cmd_line: Optional[str] = None,
    cwd: Optional[str] = None,
    creation_flags: int = 0,
) -> tuple[bool, str]:
    """Launch a binary using the desktop Explorer medium-IL token instead of Admin."""
    shell_pid = _find_explorer_pid()
    if not shell_pid:
        return False, "Не найден процесс explorer.exe для понижения привилегий."

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.DuplicateTokenEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    adv.DuplicateTokenEx.restype = wintypes.BOOL
    adv.CreateProcessWithTokenW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    adv.CreateProcessWithTokenW.restype = wintypes.BOOL

    h_shell = wintypes.HANDLE()
    h_token = wintypes.HANDLE()
    h_primary = wintypes.HANDLE()
    pi = _PROCESS_INFORMATION()

    try:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        TOKEN_ASSIGN_PRIMARY = 0x0001
        TOKEN_DUPLICATE = 0x0002
        TOKEN_QUERY = 0x0008
        TOKEN_ADJUST_DEFAULT = 0x0080
        TOKEN_ADJUST_SESSIONID = 0x0100
        TOKEN_PRIMARY_ACCESS = (
            TOKEN_ASSIGN_PRIMARY
            | TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID
        )
        SECURITY_IMPERSONATION = 2
        TOKEN_PRIMARY = 1

        h_shell = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, shell_pid)
        if not h_shell:
            return False, f"OpenProcess(explorer.exe) error={ctypes.get_last_error()}"

        if not adv.OpenProcessToken(h_shell, TOKEN_DUPLICATE | TOKEN_QUERY, ctypes.byref(h_token)):
            return False, f"OpenProcessToken error={ctypes.get_last_error()}"

        if not adv.DuplicateTokenEx(
            h_token,
            TOKEN_PRIMARY_ACCESS,
            None,
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            ctypes.byref(h_primary),
        ):
            return False, f"DuplicateTokenEx error={ctypes.get_last_error()}"

        si = _STARTUPINFOW()
        si.cb = ctypes.sizeof(_STARTUPINFOW)
        cmd_buf = ctypes.create_unicode_buffer(cmd_line) if cmd_line else None
        # CreateProcessWithTokenW rejects DETACHED_PROCESS with ERROR_INVALID_PARAMETER (87)
        safe_flags = int(creation_flags) & ~DETACHED_PROCESS
        ok = adv.CreateProcessWithTokenW(
            h_primary,
            0,
            exe_path,
            cmd_buf,
            safe_flags,
            None,
            cwd,
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            return False, f"CreateProcessWithTokenW error={ctypes.get_last_error()}"
        return True, ""
    except Exception as exc:
        return False, str(exc)
    finally:
        for h in (pi.hThread, pi.hProcess, h_primary, h_token, h_shell):
            if h:
                try:
                    k32.CloseHandle(h)
                except Exception:
                    pass


def open_in_telegram(cfg: dict[str, Any]) -> tuple[bool, str]:
    url = build_tg_proxy_url(cfg)
    if any(ch in url for ch in ('"', "\r", "\n", "\x00")):
        return False, "Некорректные символы в ссылке подключения."
    host = str(cfg.get("host") or "127.0.0.1").strip() or "127.0.0.1"
    if host in ("0.0.0.0", "::", "::0"):
        host = "127.0.0.1"
    port = _clamp_int(cfg.get("port"), 1443, 1, 65535)
    try:
        if bk.is_admin():
            explorer_exe = bk._system_exe("explorer.exe")
            ok_launch, err_launch = _launch_unelevated(
                explorer_exe,
                cmd_line=f'"{explorer_exe}" "{url}"',
            )
            if not ok_launch:
                raise OSError(err_launch)
        else:
            os.startfile(url)
        return True, f"Открыта ссылка подключения в Telegram ({host}:{port}, secret скрыт)."
    except Exception as exc:
        return False, f"Не удалось открыть Telegram ({exc}). Нажмите «Скопировать ссылку» и вставьте её себе в «Избранное»."


def get_tg_autostart() -> tuple[bool, str]:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, TG_RUN_REG_PATH) as key:
            val, _ = winreg.QueryValueEx(key, TG_RUN_REG_NAME)
            return True, str(val)
    except FileNotFoundError:
        return False, ""
    except Exception:
        return False, ""


def set_tg_autostart(enabled: bool, exe_path: str) -> tuple[bool, str]:
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, TG_RUN_REG_PATH) as key:
            if enabled:
                if not exe_path or not Path(exe_path).is_file():
                    return False, "Не найден файл TgWsProxy_windows.exe для добавления в автозапуск."
                resolved_exe = str(Path(exe_path).resolve())
                if any(ch in resolved_exe for ch in ('"', "\r", "\n", "\x00")):
                    return False, "Путь к TgWsProxy_windows.exe содержит недопустимые символы."
                winreg.SetValueEx(key, TG_RUN_REG_NAME, 0, winreg.REG_SZ, f'"{resolved_exe}"')
                return True, "TG WS Proxy добавлен в автозапуск Windows."
            try:
                winreg.DeleteValue(key, TG_RUN_REG_NAME)
            except FileNotFoundError:
                pass
            return True, "TG WS Proxy удалён из автозапуска Windows."
    except Exception as exc:
        return False, f"Ошибка изменения автозапуска в реестре: {exc}"


def get_tg_pids() -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if "tgwsproxy" in name:
                found.append((int(proc.info["pid"]), str(proc.info.get("exe") or "")))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return found


def get_tg_listening_addresses(pids: list[int], port: int) -> Optional[list[str]]:
    """Passively inspect TCP LISTEN sockets for TG Proxy PIDs without opening connections.

    Returns bound IP list if at least one process was inspectable, or None on AccessDenied.
    """
    if not pids:
        return []
    target_port = int(port)
    bound: list[str] = []
    inspected_any = False
    denied_any = False
    for pid in pids:
        try:
            proc = psutil.Process(pid)
            conns = proc.net_connections(kind="tcp")
            inspected_any = True
            for conn in conns:
                if (
                    conn.status == psutil.CONN_LISTEN
                    and conn.laddr
                    and int(conn.laddr.port) == target_port
                ):
                    ip_str = str(conn.laddr.ip or "")
                    if ip_str and ip_str not in bound:
                        bound.append(ip_str)
        except psutil.NoSuchProcess:
            continue
        except (psutil.AccessDenied, OSError):
            denied_any = True
    if not inspected_any and denied_any:
        return None
    if denied_any and not bound:
        return None
    return bound


def check_port_listening(host: str, port: int) -> bool:
    target_host = "127.0.0.1" if host in ("0.0.0.0", "::", "::0", "") else host
    try:
        with socket.create_connection((target_host, int(port)), timeout=0.25):
            return True
    except OSError:
        return False


def parse_stats_fields(log_path: Path = TG_LOG_FILE) -> dict[str, str]:
    if not log_path.is_file():
        return {}
    try:
        with log_path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 65536))
            tail = f.read().decode("utf-8", errors="ignore")
    except Exception:
        return {}

    latest = ""
    for line in reversed(tail.splitlines()):
        if "stats:" in line:
            latest = line
            break
    if not latest:
        return {}

    pairs = dict(re.findall(r"([a-zA-Z0-9_]+)=([^\s]+)", latest))
    if not pairs:
        return {}
    return {
        "active": pairs.get("active", "0"),
        "total": pairs.get("total", "0"),
        "ws": pairs.get("ws", "0"),
        "cf": pairs.get("cf", "0"),
        "up": pairs.get("up", "0B"),
        "down": pairs.get("down", "0B"),
    }


def parse_latest_stats(log_path: Path = TG_LOG_FILE) -> str:
    fields = parse_stats_fields(log_path)
    if not fields:
        return ""
    return (
        f"Активно: {fields['active']} | Всего: {fields['total']} | "
        f"WS: {fields['ws']} | CF: {fields['cf']} | ↑{fields['up']} ↓{fields['down']}"
    )


def read_tg_log_tail(lines: int = 80, log_path: Path = TG_LOG_FILE) -> str:
    if not log_path.is_file():
        return "Файл лога пока не создан (proxy.log появится после первого запуска TG WS Proxy)."
    try:
        with log_path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 131072))
            text = f.read().decode("utf-8", errors="ignore")
        tail = text.splitlines()[-lines:]
        return "\n".join(tail)
    except Exception as exc:
        return f"Не удалось прочитать лог: {exc}"


def get_tg_local_version(exe_path: str) -> str:
    if exe_path:
        ver_file = Path(exe_path).parent / "version.txt"
        if ver_file.is_file():
            txt = ver_file.read_text(encoding="utf-8-sig", errors="ignore").strip().lstrip("vV")
            if txt:
                return txt
    cache_file = TG_APPDATA_DIR / ".update_check_cache.json"
    if cache_file.is_file():
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8", errors="ignore"))
            v = str(data.get("current_version") or data.get("version") or "").strip().lstrip("vV")
            if v:
                return v
        except Exception:
            pass
    if TG_LOG_FILE.is_file():
        try:
            with TG_LOG_FILE.open("rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 65536))
                tail = f.read().decode("utf-8", errors="ignore")
            m = re.findall(r"TG\s+WS\s+Proxy\s+v?([0-9]+(?:\.[0-9]+)+)", tail, re.IGNORECASE)
            if m:
                return m[-1]
        except Exception:
            pass
    return "?"


def get_tg_status(exe_path: str) -> TgProxyStatus:
    pids_info = get_tg_pids()
    pids = [pid for pid, _ in pids_info]
    active_exe = exe_path
    if not active_exe and pids_info and pids_info[0][1]:
        active_exe = pids_info[0][1]

    exe_exists = bool(active_exe and Path(active_exe).is_file())
    bundled = get_bundled_tg_proxy_exe()
    is_bundled = False
    if exe_exists and bundled is not None:
        try:
            is_bundled = Path(active_exe).resolve() == bundled.resolve()
        except OSError:
            is_bundled = False

    cfg = load_tg_config()
    host = str(cfg.get("host") or "127.0.0.1").strip() or "127.0.0.1"
    port = _clamp_int(cfg.get("port"), 1443, 1, 65535)
    if pids:
        bound = get_tg_listening_addresses(pids, port)
        port_open = len(bound) > 0 if bound is not None else check_port_listening(host, port)
    else:
        port_open = False
    autostart, _ = get_tg_autostart()
    stats = parse_latest_stats()

    return TgProxyStatus(
        running=bool(pids),
        pids=pids,
        exe_path=active_exe,
        exe_exists=exe_exists,
        is_bundled=is_bundled,
        local_version=get_tg_local_version(active_exe),
        host=host,
        port=port,
        port_open=port_open,
        autostart=autostart,
        stats_line=stats,
    )


def start_tg_proxy(exe_path: str) -> tuple[bool, str]:
    if not exe_path or not Path(exe_path).is_file():
        return False, "Файл TgWsProxy_windows.exe не найден."
    exe_file = Path(exe_path)
    if exe_file.suffix.lower() != ".exe" or bk._is_reparse_point(exe_file) or bk._is_reparse_point(exe_file.parent):
        return False, "Небезопасный путь к исполняемому файлу TG WS Proxy."

    if get_tg_pids():
        return True, "TG WS Proxy уже запущен."

    if not TG_CONFIG_FILE.is_file():
        save_tg_config(default_tg_config(), TG_CONFIG_FILE)

    cfg = load_tg_config()
    host = str(cfg.get("host") or "127.0.0.1").strip() or "127.0.0.1"
    port = _clamp_int(cfg.get("port"), 1443, 1, 65535)
    if check_port_listening(host, port):
        return False, f"Порт {host}:{port} уже занят другим процессом. Укажите другой порт в настройках TG WS Proxy."

    # Clear stale lock files if no process is running
    if TG_APPDATA_DIR.is_dir():
        for lf in TG_APPDATA_DIR.glob("*.lock"):
            try:
                lf.unlink()
            except OSError:
                pass

    resolved_exe = str(exe_file.resolve())
    exe_dir = str(exe_file.resolve().parent)
    if bk.is_admin():
        ok_de, err_de = _launch_unelevated(
            resolved_exe,
            cwd=exe_dir,
            creation_flags=CREATE_NEW_PROCESS_GROUP,
        )
        if not ok_de:
            return False, f"Не удалось запустить TG WS Proxy без прав администратора: {err_de}"
    else:
        try:
            subprocess.Popen(
                [resolved_exe],
                cwd=exe_dir,
                creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                close_fds=True,
            )
        except Exception as exc:
            return False, f"Не удалось запустить TG WS Proxy: {exc}"

    for _ in range(18):
        time.sleep(0.2)
        pids = get_tg_pids()
        if pids and check_port_listening(host, port):
            return True, f"TG WS Proxy запущен (PID: {pids[0][0]}, порт {port})."

    pids = get_tg_pids()
    if pids:
        return True, f"TG WS Proxy запущен (PID: {pids[0][0]})."
    return False, "Процесс TG WS Proxy не удержался после запуска (проверьте proxy.log)."


def stop_tg_proxy() -> tuple[bool, str]:
    pids_info = get_tg_pids()
    if not pids_info:
        return True, "TG WS Proxy уже остановлен."

    procs: list[psutil.Process] = []
    for pid, _ in pids_info:
        try:
            p = psutil.Process(pid)
            p.terminate()
            procs.append(p)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    _, alive = psutil.wait_procs(procs, timeout=3.0)
    killed_procs: list[psutil.Process] = []
    for p in alive:
        try:
            p.kill()
            killed_procs.append(p)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    if killed_procs:
        psutil.wait_procs(killed_procs, timeout=2.0)
    if TG_APPDATA_DIR.is_dir():
        for lf in TG_APPDATA_DIR.glob("*.lock"):
            try:
                lf.unlink()
            except OSError:
                pass

    if get_tg_pids():
        return False, "Не удалось остановить TG WS Proxy (возможно, запущен с более высокими правами)."
    return True, "TG WS Proxy остановлен."


def restart_tg_proxy(exe_path: str) -> tuple[bool, str]:
    ok_stop, msg_stop = stop_tg_proxy()
    if not ok_stop:
        return False, msg_stop
    time.sleep(0.35)
    return start_tg_proxy(exe_path)


def get_latest_tg_release(exe_path: str) -> TgReleaseInfo:
    local_ver = get_tg_local_version(exe_path)
    try:
        raw = bk._http_get_bytes(
            TG_GITHUB_API_LATEST,
            timeout=8,
            extra_headers={"Accept": "application/vnd.github+json"},
            require_trusted_host=True,
        )
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception as exc:
        return TgReleaseInfo(
            local_version=local_ver,
            remote_version="",
            update_available=False,
            release_url="",
            exe_url="",
            error=f"Ошибка проверки обновлений TG WS Proxy: {exc}",
        )

    tag = str(data.get("tag_name") or "").strip()
    remote_ver = tag.lstrip("vV")
    default_rel_url = f"{TG_GITHUB_RELEASE_URL}{tag}" if tag else TG_GITHUB_RELEASE_URL
    cand_rel_url = str(data.get("html_url") or "")
    rel_url = cand_rel_url if bk.is_trusted_release_url(cand_rel_url) else default_rel_url
    exe_url = ""
    exe_sha256 = ""
    for asset in data.get("assets", []):
        name = str(asset.get("name") or "")
        cand_dl = str(asset.get("browser_download_url") or "")
        if name.lower() == "tgwsproxy_windows.exe" and bk.is_trusted_download_url(
            cand_dl, repo_prefix="Flowseal/tg-ws-proxy"
        ):
            exe_url = cand_dl
            dig = str(asset.get("digest") or "").strip()
            m_dig = re.fullmatch(r"sha256:([0-9a-fA-F]{64})", dig, re.IGNORECASE)
            if m_dig:
                exe_sha256 = m_dig.group(1).lower()
            break

    if not remote_ver or not exe_url:
        return TgReleaseInfo(
            local_version=local_ver,
            remote_version=remote_ver,
            update_available=False,
            release_url=rel_url,
            exe_url="",
            error="Не найден релиз TgWsProxy_windows.exe на GitHub.",
        )

    return TgReleaseInfo(
        local_version=local_ver,
        remote_version=remote_ver,
        update_available=bk.is_newer_version(remote_ver, local_ver),
        release_url=rel_url,
        exe_url=exe_url,
        sha256=exe_sha256,
    )


def download_and_update_tg_proxy(exe_path: str, rel: TgReleaseInfo) -> tuple[bool, str]:
    if not exe_path:
        return False, "Не указан путь к TgWsProxy_windows.exe."
    target = Path(exe_path)
    if target.name.lower() not in ("tgwsproxy_windows.exe", "tgwsproxy.exe"):
        return False, "Обновление разрешено только для файла TgWsProxy_windows.exe."
    if bk._is_reparse_point(target) or (target.parent.exists() and bk._is_reparse_point(target.parent)):
        return False, "Небезопасный целевой путь (reparse point) для TgWsProxy_windows.exe."
    if not rel.exe_url:
        return False, "Отсутствует ссылка на скачивание TgWsProxy_windows.exe."
    if not bk.is_trusted_download_url(rel.exe_url, repo_prefix="Flowseal/tg-ws-proxy"):
        return False, "Отклонена ссылка на TgWsProxy_windows.exe с недоверенного домена или чужого репозитория."

    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        payload = bk._http_get_bytes(rel.exe_url, timeout=90, require_trusted_host=True)
    except Exception as exc:
        return False, f"Не удалось скачать обновление TG WS Proxy: {exc}"

    if len(payload) < 1024 * 1024 or not payload.startswith(b"MZ"):
        return False, "Скачанный файл не похож на корректный TgWsProxy_windows.exe."
    if rel.sha256 and not bk.verify_sha256_bytes(payload, rel.sha256):
        return False, "Контрольная сумма SHA-256 файла TgWsProxy_windows.exe не совпала! Обновление отменено."

    was_running = bool(get_tg_pids())
    if was_running:
        ok_stop, msg_stop = stop_tg_proxy()
        if not ok_stop:
            return False, msg_stop

    tmp_new = target.with_suffix(".exe.new")
    bak_old = target.with_suffix(".exe.bak")
    try:
        tmp_new.write_bytes(payload)
        if target.exists():
            if bak_old.exists():
                bak_old.unlink()
            target.replace(bak_old)
        tmp_new.replace(target)
        if bak_old.exists():
            try:
                bak_old.unlink()
            except OSError:
                pass
        (target.parent / "version.txt").write_text(f"{rel.remote_version}\n", encoding="utf-8")
    except Exception as exc:
        if not target.exists() and bak_old.exists():
            try:
                bak_old.replace(target)
            except OSError:
                pass
        return False, f"Ошибка замены TgWsProxy_windows.exe: {exc}"

    if was_running:
        ok_start, msg_start = start_tg_proxy(str(target))
        if not ok_start:
            return True, f"TG WS Proxy обновлён до v{rel.remote_version}, но не перезапустился: {msg_start}"

    return True, f"TG WS Proxy обновлён до версии v{rel.remote_version}."
