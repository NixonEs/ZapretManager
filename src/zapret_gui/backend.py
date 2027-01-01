from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import glob
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import winreg
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

import psutil

from . import APP_VERSION
from .config import (
    SAFE_LOGS_DIR,
    SAFE_PROGRAM_DATA_DIR,
    SAFE_STAGING_DIR,
    SAFE_SYSTEM_ZAPRET_DIR,
    get_app_dir,
)

_SERVICE_LOCK = threading.RLock()
_IPSET_INFO_CACHE_LOCK = threading.Lock()
_IPSET_INFO_CACHE: dict[tuple[str, int, int], tuple[str, int]] = {}
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_ERROR_SERVICE_DOES_NOT_EXIST = 1060
_WIN32_SERVICE_STATES: dict[int, str] = {
    1: "STOPPED",
    2: "START_PENDING",
    3: "STOP_PENDING",
    4: "RUNNING",
    5: "CONTINUE_PENDING",
    6: "PAUSE_PENDING",
    7: "PAUSED",
}


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


_ADVAPI32_LOCK = threading.Lock()
_ADVAPI32_DLL: Any = None


def _get_advapi32() -> Any:
    global _ADVAPI32_DLL
    if _ADVAPI32_DLL is not None:
        return _ADVAPI32_DLL
    with _ADVAPI32_LOCK:
        if _ADVAPI32_DLL is None:
            dll = ctypes.WinDLL("advapi32", use_last_error=True)
            dll.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
            dll.OpenSCManagerW.restype = wintypes.HANDLE
            dll.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
            dll.OpenServiceW.restype = wintypes.HANDLE
            dll.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SERVICE_STATUS)]
            dll.QueryServiceStatus.restype = wintypes.BOOL
            dll.CloseServiceHandle.argtypes = [wintypes.HANDLE]
            dll.CloseServiceHandle.restype = wintypes.BOOL
            _ADVAPI32_DLL = dll
        return _ADVAPI32_DLL

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200

CONFLICTING_SERVICES = ("GoodbyeDPI", "discordfix_zapret", "winws1", "winws2")

YOUTUBE_WS_MODES: dict[str, tuple[str, str]] = {
    "disabled": ("", ""),
    "ws-fake": (
        '--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 '
        '--lua-desync=multidisorder:pos=1,midsld:ip_id=zero',
        "--blob=gz:0x00000000",
    ),
    "ws-disorder": (
        "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero",
        "",
    ),
    "ws-disorder2": (
        "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
        "",
    ),
}

GITHUB_VERSION_URL = (
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/.service/version.txt"
)
GITHUB_RELEASE_URL = "https://github.com/Flowseal/zapret-discord-youtube/releases/tag/"
GITHUB_API_LATEST_URL = (
    "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest"
)
GITHUB_ZIP_FALLBACK_TEMPLATE = (
    "https://github.com/Flowseal/zapret-discord-youtube/releases/download/{ver}/zapret-discord-youtube-{ver}.zip"
)
GITHUB_IPSET_URL = (
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/ipset-service.txt"
)
GITHUB_HOSTS_URL = (
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/hosts"
)
APP_GITHUB_API_LATEST = "https://api.github.com/repos/NixonEs/ZapretManager/releases/latest"
APP_GITHUB_RELEASE_URL = "https://github.com/NixonEs/ZapretManager/releases/tag/"

TRUSTED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
TRUSTED_RELEASE_PAGE_HOSTS = frozenset({"github.com"})
PROTECTED_HOSTS_SUFFIXES = (
    "github.com",
    "githubusercontent.com",
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "google.com",
    "gosuslugi.ru",
    "nalog.gov.ru",
    "sberbank.ru",
    "tbank.ru",
    "tinkoff.ru",
    "vtb.ru",
    "alfabank.ru",
    "raiffeisen.ru",
    "gazprombank.ru",
    "cbr.ru",
)
_HOST_LABEL_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)

SELF_UPDATE_PS1_SCRIPT = """param(
    [Parameter(Mandatory=$true)][int]$TargetPid,
    [Parameter(Mandatory=$true)][string]$PayloadDir,
    [Parameter(Mandatory=$true)][string]$AppDir,
    [Parameter(Mandatory=$true)][string]$StageDir,
    [Parameter(Mandatory=$false)][string]$LogFile = ""
)
$ErrorActionPreference = 'Stop'
if (-not $LogFile) {
    $LogFile = Join-Path $env:ProgramData 'Zapret2Manager\\logs\\last_update.log'
}

function Assert-NotReparsePoint([string]$P) {
    if ([string]::IsNullOrWhiteSpace($P)) { return }
    if (Test-Path -LiteralPath $P) {
        $item = Get-Item -LiteralPath $P -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Unsafe reparse point detected: $P"
        }
    }
}

$logParent = Split-Path -Parent $LogFile
if ($logParent -and -not (Test-Path -LiteralPath $logParent)) {
    New-Item -ItemType Directory -Path $logParent -Force | Out-Null
}
Assert-NotReparsePoint $logParent
Assert-NotReparsePoint $LogFile

function Write-UpdLog([string]$Msg) {
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Add-Content -LiteralPath $LogFile -Value "[$ts] $Msg" -Encoding UTF8 -ErrorAction SilentlyContinue
}

Set-Content -LiteralPath $LogFile -Value "Starting update PID=$TargetPid -> $AppDir" -Encoding UTF8 -ErrorAction SilentlyContinue
for ($i = 0; $i -lt 60; $i++) {
    if (-not (Get-Process -Id $TargetPid -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 500
}
Start-Sleep -Milliseconds 600

try {
    Assert-NotReparsePoint $StageDir
    Assert-NotReparsePoint $PayloadDir
    Assert-NotReparsePoint $AppDir

    $targetInternal = Join-Path $AppDir '_internal'
    $bakInternal = Join-Path $AppDir '_internal.upd_bak'
    $srcInternal = Join-Path $PayloadDir '_internal'
    $targetExe = Join-Path $AppDir 'ZapretManager.exe'
    $bakExe = Join-Path $AppDir 'ZapretManager.exe.upd_bak'
    $srcExe = Join-Path $PayloadDir 'ZapretManager.exe'
    $srcReadme = Join-Path $PayloadDir 'README.txt'
    $targetReadme = Join-Path $AppDir 'README.txt'

    Assert-NotReparsePoint $targetInternal
    Assert-NotReparsePoint $bakInternal
    Assert-NotReparsePoint $targetExe
    Assert-NotReparsePoint $bakExe

    if ((Test-Path -LiteralPath $targetExe) -and -not (Test-Path -LiteralPath $bakExe)) {
        Copy-Item -LiteralPath $targetExe -Destination $bakExe -Force
    }

    $applied = $false
    $lastErr = $null
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        try {
            if (Test-Path -LiteralPath $targetInternal) {
                if (-not (Test-Path -LiteralPath $bakInternal)) {
                    Move-Item -LiteralPath $targetInternal -Destination $bakInternal -Force
                } else {
                    Remove-Item -LiteralPath $targetInternal -Recurse -Force
                }
            }
            Copy-Item -LiteralPath $srcInternal -Destination $targetInternal -Recurse -Force
            Copy-Item -LiteralPath $srcExe -Destination $targetExe -Force
            if (Test-Path -LiteralPath $srcReadme) {
                Copy-Item -LiteralPath $srcReadme -Destination $targetReadme -Force
            }
            if (Test-Path -LiteralPath $bakInternal) {
                Remove-Item -LiteralPath $bakInternal -Recurse -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $bakExe) {
                Remove-Item -LiteralPath $bakExe -Force -ErrorAction SilentlyContinue
            }
            $applied = $true
            break
        } catch {
            $lastErr = $_
            Write-UpdLog "Attempt $attempt failed: $($_.Exception.Message)"
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $applied) {
        Write-UpdLog "Update retries exhausted, restoring backup..."
        if ((Test-Path -LiteralPath $bakInternal) -and (Test-Path -LiteralPath $targetInternal)) {
            Remove-Item -LiteralPath $targetInternal -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ((Test-Path -LiteralPath $bakInternal) -and -not (Test-Path -LiteralPath $targetInternal)) {
            Move-Item -LiteralPath $bakInternal -Destination $targetInternal -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $bakExe) {
            Copy-Item -LiteralPath $bakExe -Destination $targetExe -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $bakExe -Force -ErrorAction SilentlyContinue
        }
        throw $lastErr
    }

    Write-UpdLog "Files replaced in $AppDir, launching ZapretManager.exe..."
    Start-Process -FilePath $targetExe -ArgumentList '--wait-instance' -WorkingDirectory $AppDir -WindowStyle Normal | Out-Null
    Write-UpdLog "SUCCESS"
} catch {
    Write-UpdLog "FAILED: $($_.Exception.Message)"
    throw
} finally {
    Set-Location -LiteralPath $env:SystemRoot -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $StageDir) {
        try {
            Assert-NotReparsePoint $StageDir
            Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
        } catch { }
    }
}
"""


def _is_trusted_https_url(url: str, allowed_hosts: frozenset[str]) -> bool:
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except Exception:
        return False
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return parsed.hostname.lower() in allowed_hosts


def is_trusted_download_url(url: str, repo_prefix: Optional[str] = None) -> bool:
    if not _is_trusted_https_url(url, TRUSTED_DOWNLOAD_HOSTS):
        return False
    if not repo_prefix:
        return True
    parsed = urllib.parse.urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    pref = repo_prefix.strip("/").lower()
    if host in ("github.com", "raw.githubusercontent.com"):
        return path.startswith(f"/{pref}/") or path == f"/{pref}"
    if host == "api.github.com":
        return path.startswith(f"/repos/{pref}/") or path == f"/repos/{pref}"
    return True


def is_trusted_release_url(url: str) -> bool:
    return _is_trusted_https_url(url, TRUSTED_RELEASE_PAGE_HOSTS)


class _TrustedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = urllib.parse.urljoin(req.full_url, newurl)
        if not is_trusted_download_url(target):
            raise urllib.error.URLError(f"Отклонён ненадёжный редирект: {target}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _safe_child_path(base_dir: Path, filename: str) -> Path:
    name = (filename or "").strip()
    if not name or "/" in name or "\\" in name or ".." in name or ":" in name or "\x00" in name:
        raise ValueError(f"Небезопасное имя файла: {filename}")
    base_resolved = base_dir.resolve()
    cand = (base_resolved / name).resolve()
    if cand.parent != base_resolved:
        raise ValueError(f"Путь выходит за пределы каталога: {filename}")
    return cand


@dataclass
class AppReleaseInfo:
    local_version: str
    remote_version: str
    update_available: bool
    release_url: str
    zip_url: str
    sha256_url: str = ""
    zip_name: str = ""
    release_notes: str = ""
    error: str = ""


@dataclass
class ReleaseInfo:
    local_version: str
    remote_version: str
    update_available: bool
    release_url: str
    zip_url: str
    sha256: str = ""
    release_notes: str = ""
    error: str = ""


@dataclass
class ZapretStatus:
    zapret_dir: str
    zapret_dir_valid: bool
    local_version: str
    is_admin: bool
    zapret_service_state: str
    windivert_state: str
    active_strategy: str
    winws_pids: list[int] = field(default_factory=list)
    windivert_sys_exists: bool = False
    image_path: str = ""


@dataclass
class GameFilterConfig:
    mode: str = "disabled"  # disabled | all | tcp | udp
    tcp_range: str = "1024-65535"
    udp_range: str = "1024-65535"

    @property
    def game_filter_arg(self) -> str:
        if self.mode == "all":
            return self.tcp_range
        if self.mode == "tcp":
            return self.tcp_range
        if self.mode == "udp":
            return self.udp_range
        return "12"

    @property
    def game_filter_tcp_arg(self) -> str:
        return self.tcp_range if self.mode in ("all", "tcp") else "12"

    @property
    def game_filter_udp_arg(self) -> str:
        return self.udp_range if self.mode in ("all", "udp") else "12"


@dataclass
class ActiveFakesInfo:
    current_discord: str
    current_game: str
    available_fakes: list[str]


@dataclass
class DiagnosticItem:
    key: str
    title: str
    status: str  # ok | warn | error
    detail: str
    fix_action: Optional[str] = None  # tcp_timestamps | remove_conflicts | remove_windivert | None
    fix_data: list[str] = field(default_factory=list)


@dataclass
class ConnectivityResult:
    name: str
    url: str
    http_code: str
    time_sec: float
    ok: bool
    detail: str


def _system_exe(name: str) -> str:
    sysroot = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    sys32 = sysroot / "System32"
    low = (name or "").strip().lower()
    mapping = {
        "powershell.exe": sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe",
        "powershell": sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe",
        "sc.exe": sys32 / "sc.exe",
        "sc": sys32 / "sc.exe",
        "icacls.exe": sys32 / "icacls.exe",
        "icacls": sys32 / "icacls.exe",
        "net.exe": sys32 / "net.exe",
        "net": sys32 / "net.exe",
        "netsh.exe": sys32 / "netsh.exe",
        "netsh": sys32 / "netsh.exe",
        "taskkill.exe": sys32 / "taskkill.exe",
        "taskkill": sys32 / "taskkill.exe",
        "curl.exe": sys32 / "curl.exe",
        "curl": sys32 / "curl.exe",
        "explorer.exe": sys32 / "explorer.exe",
        "explorer": sys32 / "explorer.exe",
    }
    if low in mapping:
        return str(mapping[low])
    return name


def _resolve_cmd_args(args: list[str]) -> list[str]:
    if not args:
        return args
    first = args[0]
    if os.sep not in first and "/" not in first and ":" not in first:
        resolved = _system_exe(first)
        if resolved != first:
            return [resolved, *args[1:]]
    return args


def _is_reparse_point(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
        k32.GetFileAttributesW.restype = wintypes.DWORD
        attrs = int(k32.GetFileAttributesW(str(path)))
        if attrs != _INVALID_FILE_ATTRIBUTES and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
            return True
    except Exception:
        pass
    return False


def _assert_no_reparse_points(path: Path) -> None:
    for cand in (path, path.parent, SAFE_PROGRAM_DATA_DIR):
        if cand.exists() and _is_reparse_point(cand):
            raise PermissionError(f"Обнаружена небезопасная ссылка (reparse point): {cand}")


def _ensure_admin_private_dir(path: Path, allow_users_rx: bool = False) -> Path:
    _assert_no_reparse_points(path)
    path.mkdir(parents=True, exist_ok=True)
    if _is_reparse_point(path):
        raise PermissionError(f"Обнаружена небезопасная ссылка (reparse point): {path}")
    if is_admin():
        cmd = [
            _system_exe("icacls.exe"),
            str(path),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
        ]
        if allow_users_rx:
            cmd.extend(["/grant:r", "*S-1-5-32-545:(OI)(CI)RX"])
        rc, out, err = _run_cmd(cmd, timeout=15, encoding="oem")
        if rc != 0:
            raise PermissionError(f"Не удалось защитить права каталога {path}: {err or out}")
    return path


def _create_secure_staging_dir(prefix: str) -> Path:
    if is_admin():
        _ensure_admin_private_dir(SAFE_PROGRAM_DATA_DIR, allow_users_rx=True)
        base = _ensure_admin_private_dir(SAFE_STAGING_DIR, allow_users_rx=False)
        return Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))
    return Path(tempfile.mkdtemp(prefix=prefix))


def _run_cmd(args: list[str], timeout: int = 20, encoding: str = "utf-8") -> tuple[int, str, str]:
    resolved_args = _resolve_cmd_args(args)
    try:
        proc = subprocess.run(
            resolved_args,
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", "Превышено время ожидания команды"
    except Exception as exc:
        return -1, "", str(exc)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(script_path: Optional[str] = None) -> bool:
    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable).resolve()
        rc = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            str(exe_path),
            "--wait-instance",
            str(exe_path.parent),
            1,
        )
        return rc > 32

    python_exe = Path(sys.executable)
    pythonw = python_exe.with_name("pythonw.exe")
    exe = str(pythonw if pythonw.exists() else python_exe)
    target = script_path or str(Path(__file__).resolve().parents[2] / "run_gui.pyw")
    params = f'"{target}" --wait-instance'
    rc = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        exe,
        params,
        str(Path(target).parent),
        1,
    )
    return rc > 32


def validate_zapret_dir(zdir: str) -> bool:
    if not zdir or not zdir.strip():
        return False
    p = Path(zdir)
    return (
        p.is_dir()
        and (p / "service.bat").is_file()
        and (p / "bin" / "winws2.exe").is_file()
        and (p / "lists").is_dir()
    )


def get_local_version(zdir: str) -> str:
    sb = Path(zdir) / "service.bat"
    if not sb.is_file():
        return "?"
    try:
        txt = sb.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r'set\s+"LOCAL_VERSION=([^"]+)"', txt, re.IGNORECASE)
        return m.group(1).strip() if m else "?"
    except Exception:
        return "?"


def _query_service_state_win32(service_name: str) -> Optional[str]:
    if sys.platform != "win32" or not service_name or not str(service_name).strip():
        return None
    h_scm: Any = None
    h_svc: Any = None
    advapi32: Any = None
    try:
        advapi32 = _get_advapi32()
        h_scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
        if not h_scm:
            return None
        h_svc = advapi32.OpenServiceW(h_scm, str(service_name), _SERVICE_QUERY_STATUS)
        if not h_svc:
            err = ctypes.get_last_error()
            if err == _ERROR_SERVICE_DOES_NOT_EXIST:
                return "NOT_FOUND"
            return None
        status = _SERVICE_STATUS()
        if not advapi32.QueryServiceStatus(h_svc, ctypes.byref(status)):
            return None
        return _WIN32_SERVICE_STATES.get(int(status.dwCurrentState))
    except Exception:
        return None
    finally:
        if advapi32 is not None:
            if h_svc:
                try:
                    advapi32.CloseServiceHandle(h_svc)
                except Exception:
                    pass
            if h_scm:
                try:
                    advapi32.CloseServiceHandle(h_scm)
                except Exception:
                    pass


def query_service_state(service_name: str) -> str:
    win32_state = _query_service_state_win32(service_name)
    if win32_state is not None:
        return "NOT_INSTALLED" if win32_state == "NOT_FOUND" else win32_state
    rc, out, err = _run_cmd(["sc.exe", "query", service_name], timeout=8, encoding="oem")
    combined = f"{out}\n{err}"
    if rc != 0:
        if "1060" in combined or "не установлена" in combined.lower() or "does not exist" in combined.lower():
            return "NOT_INSTALLED"
        return "UNKNOWN"
    m = re.search(
        r":\s*\d+\s+(STOPPED|START_PENDING|STOP_PENDING|RUNNING|CONTINUE_PENDING|PAUSE_PENDING|PAUSED)\b",
        out,
        re.IGNORECASE,
    )
    if m:
        return m.group(1).upper()
    return "UNKNOWN"


def get_service_registry_info() -> tuple[str, str]:
    strategy = ""
    image_path = ""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\zapret",
        ) as key:
            try:
                strategy, _ = winreg.QueryValueEx(key, "zapret-discord-youtube")
            except FileNotFoundError:
                pass
            try:
                image_path, _ = winreg.QueryValueEx(key, "ImagePath")
            except FileNotFoundError:
                pass
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return str(strategy or ""), str(image_path or "")


def get_winws_pids() -> list[int]:
    pids: list[int] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in ("winws2.exe", "winws.exe"):
                pids.append(int(proc.info["pid"]))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return pids


def get_status(zdir: str) -> ZapretStatus:
    valid = validate_zapret_dir(zdir)
    strategy, image_path = get_service_registry_info()
    bin_dir = Path(zdir) / "bin"
    sys_exists = any(bin_dir.glob("*.sys")) if bin_dir.is_dir() else False
    return ZapretStatus(
        zapret_dir=zdir,
        zapret_dir_valid=valid,
        local_version=get_local_version(zdir) if valid else "?",
        is_admin=is_admin(),
        zapret_service_state=query_service_state("zapret"),
        windivert_state=query_service_state("WinDivert"),
        active_strategy=strategy,
        winws_pids=get_winws_pids(),
        windivert_sys_exists=sys_exists,
        image_path=image_path,
    )


def _natural_sort_key(name: str) -> str:
    return re.sub(r"(\d+)", lambda m: m.group(1).zfill(8), name.lower())


def list_strategies(zdir: str) -> list[str]:
    p = Path(zdir)
    if not p.is_dir():
        return []
    bats = [
        f.name
        for f in p.glob("*.bat")
        if f.is_file() and not f.name.lower().startswith("service")
    ]
    return sorted(bats, key=_natural_sort_key)


DEFAULT_STRATEGY_PREFERENCE: tuple[str, ...] = (
    "general (FAKE TLS AUTO ALT3).bat",
    "general (FAKE TLS AUTO ALT4).bat",
    "general (FAKE TLS AUTO ALT2).bat",
    "general.bat",
)


def pick_default_strategy(strategies: list[str]) -> str:
    if not strategies:
        return ""
    avail = set(strategies)
    for pref in DEFAULT_STRATEGY_PREFERENCE:
        if pref in avail:
            return pref
    return strategies[0]


def validate_port_range(spec: str) -> Optional[str]:
    cleaned = spec.replace(" ", "").strip()
    if not cleaned:
        return None
    parts = cleaned.split(",")
    for item in parts:
        if not re.fullmatch(r"[1-9]\d*(?:-[1-9]\d*)?", item):
            return None
        if "-" in item:
            s_str, e_str = item.split("-", 1)
            if len(s_str) > 5 or len(e_str) > 5:
                return None
            s_num, e_num = int(s_str), int(e_str)
            if s_num > 65535 or e_num > 65535 or s_num > e_num:
                return None
        else:
            if len(item) > 5 or int(item) > 65535:
                return None
    return cleaned


def get_game_filter(zdir: str) -> GameFilterConfig:
    cfg = GameFilterConfig()
    flag_file = Path(zdir) / "utils" / "game_filter.enabled"
    if not flag_file.is_file():
        return cfg

    tcp_cand = ""
    udp_cand = ""
    for line in flag_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or "=" not in line:
            key = line.lower()
            if key in ("all", "tcp", "udp"):
                cfg.mode = key
            continue
        k, v = line.split("=", 1)
        k_low = k.strip().lower()
        v_str = v.strip()
        if k_low == "mode":
            cfg.mode = v_str.lower()
        elif k_low == "all":
            cfg.mode = "all"
        elif k_low == "udp":
            if v_str == "":
                cfg.mode = "udp"
            else:
                udp_cand = v_str
        elif k_low == "tcp":
            if v_str == "":
                cfg.mode = "tcp"
            else:
                tcp_cand = v_str

    valid_tcp = validate_port_range(tcp_cand)
    if valid_tcp:
        cfg.tcp_range = valid_tcp
    valid_udp = validate_port_range(udp_cand)
    if valid_udp:
        cfg.udp_range = valid_udp

    if cfg.mode not in ("disabled", "all", "tcp", "udp"):
        cfg.mode = "disabled"
    return cfg


def set_game_filter(
    zdir: str,
    mode: str,
    tcp_range: str = "1024-65535",
    udp_range: str = "1024-65535",
) -> tuple[bool, str]:
    mode = mode.lower().strip()
    if mode not in ("disabled", "all", "tcp", "udp"):
        return False, f"Неверный режим Game Filter: {mode}"
    vtcp = validate_port_range(tcp_range)
    vudp = validate_port_range(udp_range)
    if not vtcp or not vudp:
        return False, "Неверный формат диапазона портов (пример: 1024-65535 или 1024-1934,1936-65535)"

    flag_file = Path(zdir) / "utils" / "game_filter.enabled"
    flag_file.parent.mkdir(parents=True, exist_ok=True)
    flag_file.write_text(
        f"mode={mode}\ntcp={vtcp}\nudp={vudp}\n",
        encoding="utf-8",
    )
    return True, f"Game Filter сохранён: {mode} (TCP: {vtcp}, UDP: {vudp})"


def get_youtube_ws(zdir: str) -> str:
    ws_file = Path(zdir) / "utils" / "youtube_ws.enabled"
    if not ws_file.is_file():
        return "ws-disorder"
    txt = ws_file.read_text(encoding="utf-8", errors="ignore")
    for line in txt.splitlines():
        m = re.fullmatch(r"mode=([a-z][a-z0-9-]*)", line.strip(), re.IGNORECASE)
        if m:
            cand = m.group(1).lower()
            if cand in YOUTUBE_WS_MODES:
                return cand
    return "disabled"


def set_youtube_ws(zdir: str, mode: str) -> tuple[bool, str]:
    mode = mode.lower().strip()
    if mode not in YOUTUBE_WS_MODES:
        return False, f"Неизвестный режим YouTube WS: {mode}"
    ws_file = Path(zdir) / "utils" / "youtube_ws.enabled"
    ws_file.parent.mkdir(parents=True, exist_ok=True)
    ws_file.write_text(f"mode={mode}\n", encoding="utf-8")
    return True, f"Режим YouTube WS установлен: {mode}"


def get_youtube_ws_args(zdir: str) -> tuple[str, str, str]:
    mode = get_youtube_ws(zdir)
    if mode == "disabled":
        return mode, "", ""
    actions, extra = YOUTUBE_WS_MODES[mode]
    opts = (
        '--wf-tcp-empty=1 --ipcache-hostname=1 '
        '--lua-init=@"..\\lua\\wssize-compensate.lua" '
        '--lua-init=@"..\\lua\\wssize-retry.lua"'
    )
    if extra:
        opts = f"{opts} {extra}"
    profile = (
        "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com "
        "--payload=all --in-range=-s1 --lua-desync=wssize_first_retry "
        "--lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 "
        f"--payload=tls_client_hello {actions} --new"
    )
    return mode, opts, profile


def parse_strategy_bat(zdir: str, bat_name: str) -> str:
    if not str(bat_name or "").lower().endswith(".bat"):
        raise ValueError(f"Ожидался .bat-файл стратегии: {bat_name}")
    bat_path = _safe_child_path(Path(zdir), bat_name)
    if not bat_path.is_file():
        raise FileNotFoundError(f"Файл стратегии не найден: {bat_path}")

    gf = get_game_filter(zdir)
    _, yt_opts, yt_profile = get_youtube_ws_args(zdir)

    lines = bat_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    captured_parts: list[str] = ["--chdir"]
    capture = 0

    _BAT_VAR_PATTERNS = (
        (re.compile(r"%BIN%", re.IGNORECASE), ".\\"),
        (re.compile(r"%LISTS%", re.IGNORECASE), "..\\lists\\"),
        (re.compile(r"%LUA%", re.IGNORECASE), "..\\lua\\"),
        (re.compile(r"%GameFilter%", re.IGNORECASE), gf.game_filter_arg),
        (re.compile(r"%GameFilterTCP%", re.IGNORECASE), gf.game_filter_tcp_arg),
        (re.compile(r"%GameFilterUDP%", re.IGNORECASE), gf.game_filter_udp_arg),
        (re.compile(r"%YoutubeWSOptions%", re.IGNORECASE), yt_opts),
        (re.compile(r"%YoutubeWSProfile%", re.IGNORECASE), yt_profile),
    )

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            # cmd.exe `for /f` ignores blank lines while keeping capture state
            continue

        line = raw_line.lstrip()
        if capture == 0:
            if line[:6].lower() == "start " and "winws2.exe" in line.lower():
                idx = line.lower().find('winws2.exe"')
                if idx != -1:
                    line = line[idx + len('winws2.exe"') :]
                    capture = 1
                else:
                    continue
            else:
                continue

        if capture == 1:
            line = line.rstrip(" \t\r\n")
            if line.endswith("^"):
                line = line[:-1]
            else:
                capture = 2

            if line.startswith(" "):
                line = line[1:]
            if line.endswith(" "):
                line = line[:-1]

            for pat, repl in _BAT_VAR_PATTERNS:
                line = pat.sub(lambda _m, r=repl: r, line)

            captured_parts.append(line)
            if capture == 2:
                break

    if capture != 2:
        raise ValueError(f"Не удалось разобрать команду winws2.exe из {bat_name}")

    # Join with single space identically to service.bat (`set "args=!args! !line!"`)
    return " ".join(captured_parts)


def enable_tcp_timestamps() -> tuple[bool, str]:
    rc, out, _ = _run_cmd(["netsh", "interface", "tcp", "show", "global"], timeout=8, encoding="oem")
    if rc == 0 and re.search(r"timestamps\s*:\s*enabled|метки\s+времени.*включен", out, re.IGNORECASE):
        return True, "TCP timestamps уже включены"
    rc2, out2, err2 = _run_cmd(
        ["netsh", "interface", "tcp", "set", "global", "timestamps=enabled"],
        timeout=8,
        encoding="oem",
    )
    if rc2 == 0:
        return True, "TCP timestamps включены"
    return False, err2 or out2 or "Не удалось включить TCP timestamps (нужны права администратора)"


def _is_file_readable(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            f.read(1)
        return True
    except OSError:
        return False


def _is_system_service_dir(zdir: str) -> bool:
    if not zdir or not zdir.strip():
        return False
    try:
        resolved = os.path.normcase(os.path.abspath(str(Path(zdir).resolve())))
    except OSError:
        return False
    sys_roots: list[Path] = [SAFE_SYSTEM_ZAPRET_DIR.parent]
    for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
        val = os.environ.get(env_key, "").strip()
        if val:
            sys_roots.append(Path(val))
    for root in sys_roots:
        try:
            root_norm = os.path.normcase(os.path.abspath(str(root.resolve())))
        except OSError:
            continue
        if resolved == root_norm or resolved.startswith(root_norm + os.sep):
            return True
    return False


def restore_inherited_directory_acl(zdir: str) -> tuple[bool, str]:
    base = Path(zdir)
    if not base.is_dir():
        return False, f"Папка Zapret не найдена: {zdir}"
    targets = [p for p in (base / "bin", base / "lua") if p.is_dir()]
    if not targets:
        return False, "Не найдены каталоги службы (bin/lua)."
    errors: list[str] = []
    for target in targets:
        rc1, out1, err1 = _run_cmd(
            ["icacls.exe", str(target), "/inheritance:e", "/T", "/C", "/Q"],
            timeout=20,
            encoding="oem",
        )
        rc2, out2, err2 = _run_cmd(
            ["icacls.exe", str(target), "/reset", "/T", "/C", "/Q"],
            timeout=20,
            encoding="oem",
        )
        if rc1 != 0 and rc2 != 0:
            errors.append(f"{target.name}: {err2 or out2 or err1 or out1 or f'код {rc2}'}")
    if errors:
        return False, "Ошибка восстановления прав NTFS: " + "; ".join(errors)
    return True, "Восстановлены обычные наследуемые права NTFS на bin\\ и lua\\."


def repair_broken_service_file_acls(zdir: str) -> tuple[bool, str]:
    if not zdir or not is_admin():
        return False, ""
    base = Path(zdir)
    if not base.is_dir():
        return False, ""

    probes: list[Path] = []
    winws_exe = base / "bin" / "winws2.exe"
    if winws_exe.is_file():
        probes.append(winws_exe)
    bin_dir = base / "bin"
    if bin_dir.is_dir():
        first_bin = next(bin_dir.glob("*.bin"), None)
        if first_bin is not None:
            probes.append(first_bin)
    lua_dir = base / "lua"
    if lua_dir.is_dir():
        first_lua = next(lua_dir.glob("*.lua"), None)
        if first_lua is not None:
            probes.append(first_lua)

    if any(not _is_file_readable(p) for p in probes):
        if _is_system_service_dir(zdir):
            return harden_service_directory_acl(zdir, whole_dir=True)
        return restore_inherited_directory_acl(zdir)
    return False, ""


def _format_service_start_error(prefix: str, raw_err: str) -> str:
    msg = f"{prefix}: {raw_err}"
    low = (raw_err or "").lower()
    if any(
        tok in low
        for tok in (" 5:", "ошибка: 5", "failed 5", "отказано в доступе", "access is denied")
    ):
        msg += (
            "\nПодсказка: Ошибка 5 (Отказано в доступе) обычно вызвана антивирусом/Защитником Windows "
            "(добавьте папку zapret в исключения) или правами NTFS на bin\\winws2.exe."
        )
    return msg


def harden_service_directory_acl(zdir: str, whole_dir: bool = False) -> tuple[bool, str]:
    if not is_admin():
        return False, "Для ограничения прав NTFS нужны права администратора."
    base = Path(zdir)
    if not base.is_dir():
        return False, f"Папка Zapret не найдена: {zdir}"
    try:
        _assert_no_reparse_points(base)
    except PermissionError as exc:
        return False, str(exc)

    targets = [base] if whole_dir else [p for p in (base / "bin", base / "lua") if p.is_dir()]
    if not targets:
        return False, "Не найдены каталоги службы (bin/lua) для защиты прав."

    icacls_exe = _system_exe("icacls.exe")
    errors: list[str] = []
    for target in targets:
        if _is_reparse_point(target):
            errors.append(f"{target.name}: обнаружена ссылка (reparse point)")
            continue
        # Step 1: set directory ACL WITHOUT /T so file DACLs are never wiped by (OI)(CI)-only grants.
        rc, out, err = _run_cmd(
            [
                icacls_exe,
                str(target),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-545:(OI)(CI)RX",
            ],
            timeout=20,
            encoding="oem",
        )
        if rc != 0:
            errors.append(f"{target.name}: {err or out or f'код {rc}'}")
            continue

        # Step 2: propagate clean inheritance to children (also repairs folders broken by v2.0.1).
        try:
            has_children = any(target.iterdir())
        except OSError:
            has_children = False
        if has_children:
            glob_target = str(target / "*")
            rc_rst, out_rst, err_rst = _run_cmd(
                [icacls_exe, glob_target, "/reset", "/T", "/C", "/Q"],
                timeout=20,
                encoding="oem",
            )
            if rc_rst != 0:
                _run_cmd(
                    [
                        icacls_exe,
                        glob_target,
                        "/grant:r",
                        "*S-1-5-18:F",
                        "/grant:r",
                        "*S-1-5-32-544:F",
                        "/grant:r",
                        "*S-1-5-32-545:RX",
                        "/T",
                        "/C",
                        "/Q",
                    ],
                    timeout=20,
                    encoding="oem",
                )
                rc_rst2, out_rst2, err_rst2 = _run_cmd(
                    [icacls_exe, glob_target, "/reset", "/T", "/C", "/Q"],
                    timeout=20,
                    encoding="oem",
                )
                if rc_rst2 != 0:
                    errors.append(
                        f"{target.name} (reset): {err_rst2 or out_rst2 or err_rst or out_rst or f'код {rc_rst2}'}"
                    )

    winws_exe = base / "bin" / "winws2.exe"
    if winws_exe.is_file() and not _is_file_readable(winws_exe):
        _run_cmd([icacls_exe, str(base / "bin"), "/reset", "/T", "/C", "/Q"], timeout=20, encoding="oem")
        errors.append("bin\\winws2.exe оказался недоступен для чтения; права сброшены к наследуемым.")

    if errors:
        return False, "Ошибка защиты прав NTFS: " + "; ".join(errors)
    return True, f"Права NTFS защищены (запись только у SYSTEM и Администраторов) для {len(targets)} кат."


def check_service_acl_risky(zdir: str) -> tuple[bool, str]:
    bin_dir = Path(zdir) / "bin"
    if not bin_dir.is_dir():
        return False, "Каталог bin\\ не найден"
    rc, out, _ = _run_cmd(["icacls.exe", str(bin_dir)], timeout=8, encoding="oem")
    if rc != 0 or not out:
        return False, "Не удалось проверить права ACL каталога bin\\"

    allowed_principals = frozenset(
        {
            "nt authority\\system",
            "nt authority\\система",
            "builtin\\administrators",
            "builtin\\администраторы",
            "nt service\\trustedinstaller",
            "*s-1-5-18",
            "s-1-5-18",
            "*s-1-5-32-544",
            "s-1-5-32-544",
            "*s-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            "s-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        }
    )
    prefix_raw = str(bin_dir).strip().lower()
    prefix_res = ""
    try:
        prefix_res = str(bin_dir.resolve()).strip().lower()
    except OSError:
        pass

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        for pref in (prefix_res, prefix_raw):
            if pref and low.startswith(pref):
                line = line[len(pref) :].strip()
                break
        if ":" not in line:
            continue
        principal_raw, perms = line.split(":", 1)
        principal = principal_raw.strip().lower()
        if not principal or principal in allowed_principals:
            continue
        if re.search(r"\((?:[^)]*,)?(?:f|m|w|wd|ad|wea|wa)(?:,[^)]*)?\)", perms, re.IGNORECASE):
            return (
                True,
                f"Обнаружены права записи ({principal_raw.strip()}) в bin\\ — рекомендуется ограничить права ACL для защиты службы SYSTEM.",
            )
    return False, "Права доступа к bin\\ защищены (запись только у SYSTEM и Администраторов)"


def _wait_service_state(
    service_name: str,
    expected_states: tuple[str, ...],
    timeout_sec: float = 6.0,
    poll_sec: float = 0.25,
) -> str:
    deadline = time.monotonic() + max(0.0, float(timeout_sec))
    state = query_service_state(service_name)
    while state not in expected_states and time.monotonic() < deadline:
        time.sleep(poll_sec)
        state = query_service_state(service_name)
    return state


def _extract_service_zapret_dir(image_path: str) -> str:
    if not image_path:
        return ""
    m = re.search(r'"?([^"]+?)[\\/]bin[\\/]winws2?\.exe', str(image_path), re.IGNORECASE)
    return m.group(1).strip() if m else ""


def _files_identical(src_file: Path, dst_file: Path) -> bool:
    """Return True if dst_file exists with identical size and SHA-256 digest."""
    if not dst_file.is_file():
        return False
    try:
        if src_file.stat().st_size != dst_file.stat().st_size:
            return False
        return _sha256_file(src_file) == _sha256_file(dst_file)
    except OSError:
        return False


def _copy_tree_skip_identical(src_dir: Path, dst_dir: Path) -> None:
    """Copy directory tree recursively while skipping identical files (avoids overwriting locked drivers)."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_dir):
        rel = Path(root).relative_to(src_dir)
        cur_dst = dst_dir / rel
        cur_dst.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            (cur_dst / d).mkdir(parents=True, exist_ok=True)
        for fn in files:
            src_file = Path(root) / fn
            dst_file = cur_dst / fn
            if _files_identical(src_file, dst_file):
                continue
            shutil.copy2(src_file, dst_file)


def sync_zapret_to_system_service_dir(
    src_zdir: str,
    dst_dir: Optional[Path] = None,
) -> tuple[bool, str, str]:
    """Mirror Zapret files into protected SAFE_SYSTEM_ZAPRET_DIR for LocalSystem execution."""
    if not validate_zapret_dir(src_zdir):
        return False, str(dst_dir or SAFE_SYSTEM_ZAPRET_DIR), "Указана некорректная папка Zapret 2.0.0."

    src = Path(src_zdir).resolve()
    dst = Path(dst_dir) if dst_dir is not None else SAFE_SYSTEM_ZAPRET_DIR
    if dst_dir is None and _is_system_service_dir(str(src)):
        return True, str(src), ""

    try:
        if dst.resolve() == src:
            return True, str(src), ""
    except OSError:
        pass

    try:
        if is_admin() and dst_dir is None:
            _ensure_admin_private_dir(SAFE_PROGRAM_DATA_DIR, allow_users_rx=True)
        _assert_no_reparse_points(dst)
        dst.mkdir(parents=True, exist_ok=True)
        if _is_reparse_point(dst):
            return False, str(dst), f"Небезопасная ссылка (reparse point): {dst}"

        # Mirror *.bat strategies cleanly so stale bats are removed
        src_bats = {p.name.lower(): p for p in src.glob("*.bat") if p.is_file()}
        for old_bat in dst.glob("*.bat"):
            if old_bat.name.lower() not in src_bats:
                old_bat.unlink()
        for item in src.iterdir():
            dst_item = dst / item.name
            if item.is_dir():
                if item.name.lower() in ("bin", "lua", "lists", "utils"):
                    _copy_tree_skip_identical(item, dst_item)
            elif item.is_file() and not _files_identical(item, dst_item):
                shutil.copy2(item, dst_item)

        resolved_dst = str(dst.resolve())
        if is_admin():
            acl_ok, acl_msg = harden_service_directory_acl(resolved_dst, whole_dir=True)
            if not acl_ok:
                return False, resolved_dst, acl_msg
        return True, resolved_dst, f"Файлы службы синхронизированы в защищённую папку: {resolved_dst}"
    except Exception as exc:
        return False, str(dst), f"Не удалось изолировать файлы службы в {dst}: {exc}"


def _stop_zapret_for_mutation(stop_drivers: bool = False) -> None:
    _run_cmd(["net", "stop", "zapret"], timeout=15, encoding="oem")
    _wait_service_state("zapret", ("STOPPED", "NOT_INSTALLED"), timeout_sec=6.0)
    for pname in ("winws.exe", "winws2.exe"):
        _run_cmd(["taskkill.exe", "/IM", pname, "/F"], timeout=6, encoding="oem")
    if stop_drivers:
        for drv in ("WinDivert", "WinDivert14"):
            if query_service_state(drv) != "NOT_INSTALLED":
                _run_cmd(["net", "stop", drv], timeout=12, encoding="oem")
                _wait_service_state(drv, ("STOPPED", "NOT_INSTALLED"), timeout_sec=6.0)


def install_service(zdir: str, bat_name: str) -> tuple[bool, str]:
    if not is_admin():
        return False, "Для установки службы нужны права администратора."
    if not validate_zapret_dir(zdir):
        return False, "Указана некорректная папка Zapret 2.0.0."

    with _SERVICE_LOCK:
        _stop_zapret_for_mutation(stop_drivers=False)

        if _is_system_service_dir(zdir):
            service_zdir = str(Path(zdir).resolve())
            acl_ok, acl_msg = harden_service_directory_acl(service_zdir, whole_dir=True)
            if not acl_ok:
                return False, acl_msg
        else:
            sync_ok, service_zdir, sync_msg = sync_zapret_to_system_service_dir(zdir)
            if not sync_ok:
                return False, sync_msg
            acl_ok, acl_msg = True, ""

        try:
            raw_args = parse_strategy_bat(service_zdir, bat_name)
        except Exception as exc:
            return False, str(exc)

        enable_tcp_timestamps()

        bin_exe = str(Path(service_zdir) / "bin" / "winws2.exe")
        full_bin_path = f'"{bin_exe}" {raw_args}'

        if query_service_state("zapret") != "NOT_INSTALLED":
            _run_cmd(["sc.exe", "delete", "zapret"], timeout=10, encoding="oem")
            _wait_service_state("zapret", ("NOT_INSTALLED",), timeout_sec=6.0)

        rc, out, err = -1, "", ""
        for _ in range(6):
            rc, out, err = _run_cmd(
                [
                    "sc.exe",
                    "create",
                    "zapret",
                    "binPath=",
                    full_bin_path,
                    "DisplayName=",
                    "zapret",
                    "start=",
                    "auto",
                ],
                timeout=15,
                encoding="oem",
            )
            if rc == 0:
                break
            combined = f"{out}\n{err}".lower()
            if rc in (1072, 1073) or any(tok in combined for tok in ("1072", "1073", "marked for deletion", "отмечена для удаления")):
                time.sleep(0.4)
                continue
            break

        if rc != 0:
            return False, f"Ошибка создания службы zapret: {err or out}"

        _run_cmd(["sc.exe", "description", "zapret", "Zapret DPI bypass software"], timeout=10, encoding="oem")

        rc_start, out_start, err_start = _run_cmd(["sc.exe", "start", "zapret"], timeout=15, encoding="oem")
        if rc_start != 0:
            return False, _format_service_start_error("Служба создана, но не запустилась", err_start or out_start)

        final_state = _wait_service_state("zapret", ("RUNNING",), timeout_sec=6.0)
        if final_state != "RUNNING":
            return False, _format_service_start_error(
                "Служба создана, но не перешла в состояние RUNNING",
                f"Текущее состояние: {final_state}",
            )

        stem = Path(bat_name).stem
        try:
            with winreg.CreateKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\zapret",
            ) as key:
                winreg.SetValueEx(key, "zapret-discord-youtube", 0, winreg.REG_SZ, stem)
        except Exception as exc:
            return True, f"Служба запущена ({stem}), но не удалось записать имя стратегии в реестр: {exc}"

        iso_note = ""
        if Path(service_zdir).resolve() != Path(zdir).resolve():
            iso_note = f" (файлы службы изолированы в {service_zdir})"
        acl_note = "" if acl_ok else f" Предупреждение ACL: {acl_msg}"
        return True, f"Служба zapret установлена и запущена со стратегией «{stem}».{iso_note}{acl_note}"


def restart_service(zdir: Optional[str] = None) -> tuple[bool, str]:
    if not is_admin():
        return False, "Для перезапуска службы нужны права администратора."

    with _SERVICE_LOCK:
        state = query_service_state("zapret")
        if state == "NOT_INSTALLED":
            return False, "Служба zapret не установлена. Выберите стратегию и нажмите «Установить / Переустановить службу»."

        if state in ("RUNNING", "START_PENDING", "PAUSED", "STOP_PENDING"):
            _stop_zapret_for_mutation(stop_drivers=False)

        if zdir and validate_zapret_dir(zdir) and not _is_system_service_dir(zdir):
            _, img_path = get_service_registry_info()
            svc_dir = _extract_service_zapret_dir(img_path)
            if svc_dir and _is_system_service_dir(svc_dir):
                sync_ok, _, sync_msg = sync_zapret_to_system_service_dir(zdir)
                if not sync_ok:
                    return False, sync_msg

        rc, out, err = _run_cmd(["sc.exe", "start", "zapret"], timeout=15, encoding="oem")
        if rc != 0:
            return False, _format_service_start_error("Не удалось запустить службу zapret", err or out)

        final_state = _wait_service_state("zapret", ("RUNNING",), timeout_sec=6.0)
        if final_state == "RUNNING":
            return True, "Служба zapret перезапущена."
        return False, _format_service_start_error(
            "Служба zapret не перешла в состояние RUNNING",
            f"Текущее состояние: {final_state}",
        )


def pause_service() -> tuple[bool, str]:
    if not is_admin():
        return False, "Для постановки службы на паузу нужны права администратора."
    with _SERVICE_LOCK:
        state = query_service_state("zapret")
        if state == "NOT_INSTALLED":
            return False, "Служба zapret не установлена."
        if state == "STOPPED" and not get_winws_pids():
            return True, "Служба zapret уже на паузе."

        _stop_zapret_for_mutation(stop_drivers=False)
        final_state = _wait_service_state("zapret", ("STOPPED", "NOT_INSTALLED"), timeout_sec=3.0)
        rem_pids = get_winws_pids()
        if final_state in ("STOPPED", "NOT_INSTALLED") and not rem_pids:
            return True, "Служба zapret поставлена на паузу (можно включать VPN)."
        return False, f"Не удалось полностью остановить службу zapret (состояние: {final_state}, PID: {rem_pids or 'нет'})."


def resume_service() -> tuple[bool, str]:
    if not is_admin():
        return False, "Для возобновления службы нужны права администратора."
    with _SERVICE_LOCK:
        state = query_service_state("zapret")
        if state == "NOT_INSTALLED":
            return False, "Служба zapret не установлена. Выберите стратегию и установите службу."
        if state == "RUNNING" and get_winws_pids():
            return True, "Служба zapret уже работает."

        rc, out, err = _run_cmd(["sc.exe", "start", "zapret"], timeout=15, encoding="oem")
        if rc != 0:
            return False, _format_service_start_error("Не удалось возобновить службу zapret", err or out)

        final_state = _wait_service_state("zapret", ("RUNNING",), timeout_sec=6.0)
        if final_state == "RUNNING":
            return True, "Служба zapret возобновлена."
        return False, _format_service_start_error(
            "Служба zapret не перешла в состояние RUNNING",
            f"Текущее состояние: {final_state}",
        )


def remove_service() -> tuple[bool, str]:
    if not is_admin():
        return False, "Для удаления службы нужны права администратора."

    with _SERVICE_LOCK:
        logs: list[str] = []
        if query_service_state("zapret") != "NOT_INSTALLED":
            _run_cmd(["net", "stop", "zapret"], timeout=15, encoding="oem")
            _wait_service_state("zapret", ("STOPPED", "NOT_INSTALLED"), timeout_sec=6.0)
            rc, out, err = _run_cmd(["sc.exe", "delete", "zapret"], timeout=10, encoding="oem")
            if rc == 0:
                _wait_service_state("zapret", ("NOT_INSTALLED",), timeout_sec=4.0)
            logs.append("Служба zapret удалена" if rc == 0 else f"zapret: {err or out}")
        else:
            logs.append("Служба zapret не была установлена")

        for pname in ("winws.exe", "winws2.exe"):
            _run_cmd(["taskkill.exe", "/IM", pname, "/F"], timeout=8, encoding="oem")

        for drv in ("WinDivert", "WinDivert14"):
            if query_service_state(drv) != "NOT_INSTALLED":
                _run_cmd(["net", "stop", drv], timeout=12, encoding="oem")
                _wait_service_state(drv, ("STOPPED", "NOT_INSTALLED"), timeout_sec=6.0)
                _run_cmd(["sc.exe", "delete", drv], timeout=10, encoding="oem")
                logs.append(f"Драйвер {drv} остановлен и удалён")

        return True, "; ".join(logs)


def _invalidate_ipset_cache(list_file: Path) -> None:
    target = str(list_file)
    with _IPSET_INFO_CACHE_LOCK:
        for key in [k for k in _IPSET_INFO_CACHE if k[0] == target]:
            _IPSET_INFO_CACHE.pop(key, None)


def get_ipset_info(zdir: str) -> tuple[str, int, bool]:
    list_file = Path(zdir) / "lists" / "ipset-all.txt"
    backup_file = Path(zdir) / "lists" / "ipset-all.txt.backup"
    has_backup = backup_file.is_file()
    if not list_file.is_file():
        return "any", 0, has_backup
    try:
        st = list_file.stat()
    except OSError:
        return "any", 0, has_backup
    cache_key = (str(list_file), st.st_mtime_ns, st.st_size)
    with _IPSET_INFO_CACHE_LOCK:
        cached = _IPSET_INFO_CACHE.get(cache_key)
    if cached is not None:
        return cached[0], cached[1], has_backup
    lines = list_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    non_empty = [l for l in lines if l.strip()]
    if len(non_empty) == 0:
        parsed = ("any", 0)
    elif any("203.0.113.113/32" in l for l in non_empty):
        parsed = ("none", len(non_empty))
    else:
        parsed = ("loaded", len(non_empty))
    with _IPSET_INFO_CACHE_LOCK:
        if len(_IPSET_INFO_CACHE) >= 64:
            _IPSET_INFO_CACHE.clear()
        _IPSET_INFO_CACHE[cache_key] = parsed
    return parsed[0], parsed[1], has_backup


def set_ipset_mode(zdir: str, target_mode: str) -> tuple[bool, str]:
    target_mode = target_mode.lower().strip()
    if target_mode not in ("loaded", "none", "any"):
        return False, f"Неизвестный режим IPSet: {target_mode}"

    list_file = Path(zdir) / "lists" / "ipset-all.txt"
    backup_file = Path(zdir) / "lists" / "ipset-all.txt.backup"
    list_file.parent.mkdir(parents=True, exist_ok=True)
    current_mode, _, _ = get_ipset_info(zdir)

    if current_mode == target_mode:
        return True, f"IPSet уже находится в режиме {target_mode}."

    # Preserve loaded list into backup if currently loaded
    if current_mode == "loaded" and list_file.is_file():
        shutil.copy2(list_file, backup_file)

    if target_mode == "none":
        list_file.write_text("203.0.113.113/32\n", encoding="utf-8")
        _invalidate_ipset_cache(list_file)
        return True, "IPSet переключён в режим «none» (фильтрация по IP-списку отключена, работают списки доменов)."
    if target_mode == "any":
        list_file.write_text("", encoding="utf-8")
        _invalidate_ipset_cache(list_file)
        return True, "IPSet переключён в режим «any» (обход применяется ко всем IP-адресам)."

    # target_mode == "loaded"
    if backup_file.is_file():
        shutil.copy2(backup_file, list_file)
        _invalidate_ipset_cache(list_file)
        return True, "IPSet переключён в режим «loaded» (восстановлен список из резервной копии)."
    return False, "Резервная копия ipset-all.txt.backup не найдена. Нажмите «Обновить IPSet» во вкладке обновлений."


def get_check_updates(zdir: str) -> bool:
    return (Path(zdir) / "utils" / "check_updates.enabled").is_file()


def set_check_updates(zdir: str, enabled: bool) -> tuple[bool, str]:
    flag = Path(zdir) / "utils" / "check_updates.enabled"
    flag.parent.mkdir(parents=True, exist_ok=True)
    if enabled:
        flag.write_text("ENABLED\n", encoding="utf-8")
        return True, "Автопроверка обновлений включена."
    if flag.exists():
        flag.unlink()
    return True, "Автопроверка обновлений отключена."


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_active_fakes(zdir: str) -> ActiveFakesInfo:
    bin_dir = Path(zdir) / "bin"
    if not bin_dir.is_dir():
        return ActiveFakesInfo("(не найдено)", "(не найдено)", [])

    all_bins = sorted(bin_dir.glob("*.bin"))
    if is_admin() and any(not _is_file_readable(p) for p in all_bins):
        repair_broken_service_file_acls(zdir)

    fakes: dict[str, str] = {}
    available: list[str] = []
    for p in all_bins:
        if not p.name.upper().startswith("ACTIVE_"):
            available.append(p.stem)
            try:
                fakes[_sha256_file(p)] = p.stem
            except OSError:
                continue

    disc_path = bin_dir / "ACTIVE_DISCORD_UDP.bin"
    game_path = bin_dir / "ACTIVE_GAME_UDP.bin"
    if disc_path.is_file():
        try:
            cur_disc = fakes.get(_sha256_file(disc_path), "(пользовательский)")
        except OSError:
            cur_disc = "(нет доступа)"
    else:
        cur_disc = "(не найдено)"

    if game_path.is_file():
        try:
            cur_game = fakes.get(_sha256_file(game_path), "(пользовательский)")
        except OSError:
            cur_game = "(нет доступа)"
    else:
        cur_game = "(не найдено)"

    return ActiveFakesInfo(cur_disc, cur_game, available)


def replace_active_fake(zdir: str, kind: str, source_stem: str) -> tuple[bool, str]:
    bin_dir = Path(zdir) / "bin"
    try:
        src = _safe_child_path(bin_dir, f"{source_stem}.bin")
    except ValueError as exc:
        return False, str(exc)
    if not src.is_file():
        return False, f"Файл фейка не найден: {src.name}"

    if kind == "discord":
        dst = bin_dir / "ACTIVE_DISCORD_UDP.bin"
    elif kind == "game":
        dst = bin_dir / "ACTIVE_GAME_UDP.bin"
    else:
        return False, f"Неизвестный тип фейка: {kind}"

    shutil.copyfile(src, dst)
    return True, f"{dst.name} заменён на {src.name}."


def read_list_file(zdir: str, filename: str) -> str:
    try:
        p = _safe_child_path(Path(zdir) / "lists", filename)
    except ValueError:
        return ""
    if not p.is_file():
        return ""
    return p.read_text(encoding="utf-8", errors="ignore")


def write_list_file(zdir: str, filename: str, content: str) -> tuple[bool, str]:
    if not str(filename or "").lower().endswith(".txt"):
        return False, f"Недопустимое расширение файла списка: {filename}"
    try:
        p = _safe_child_path(Path(zdir) / "lists", filename)
    except ValueError as exc:
        return False, str(exc)
    p.parent.mkdir(parents=True, exist_ok=True)
    normalized = content.replace("\r\n", "\n").strip()

    if filename == "list-general-user.txt" and not any(
        l.strip() and not l.strip().startswith("#") for l in normalized.splitlines()
    ):
        normalized = "# Never leave this file empty\ndomain.example.abc"
    elif filename == "list-exclude-user.txt" and not any(
        l.strip() and not l.strip().startswith("#") for l in normalized.splitlines()
    ):
        normalized = "domain.example.abc"
    elif filename == "ipset-exclude-user.txt" and not any(
        l.strip() and not l.strip().startswith("#") for l in normalized.splitlines()
    ):
        normalized = "203.0.113.113/32"

    p.write_text(normalized + "\n", encoding="utf-8")
    return True, f"Файл lists\\{filename} сохранён."


def scan_browser_domains(zdir: str) -> tuple[list[tuple[str, int]], list[tuple[str, int]], list[str]]:
    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    candidates: list[tuple[str, str, str]] = []

    chromium_bases = [
        ("Chrome", os.path.join(local, "Google", "Chrome", "User Data")),
        ("Edge", os.path.join(local, "Microsoft", "Edge", "User Data")),
        ("Yandex", os.path.join(local, "Yandex", "YandexBrowser", "User Data")),
        ("Brave", os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")),
        ("Vivaldi", os.path.join(local, "Vivaldi", "User Data")),
        ("Opera", os.path.join(roaming, "Opera Software", "Opera Stable")),
        ("OperaGX", os.path.join(roaming, "Opera Software", "Opera GX Stable")),
        ("Comet", os.path.join(local, "Perplexity", "Comet", "User Data")),
    ]
    for name, base in chromium_bases:
        if os.path.exists(base):
            for h in glob.glob(os.path.join(base, "History")) + glob.glob(
                os.path.join(base, "*", "History")
            ):
                candidates.append((name, "chromium", h))

    for name, base in [
        ("Firefox", os.path.join(roaming, "Mozilla", "Firefox", "Profiles")),
        ("Zen", os.path.join(roaming, "zen", "Profiles")),
    ]:
        if os.path.exists(base):
            for h in glob.glob(os.path.join(base, "*", "places.sqlite")):
                candidates.append((name, "firefox", h))

    excl = set()
    for fn in ("list-exclude.txt", "list-exclude-user.txt"):
        for line in read_list_file(zdir, fn).splitlines():
            s = line.strip().lower()
            if s and not s.startswith("#"):
                excl.add(s)

    gen = set()
    for fn in ("list-general.txt", "list-general-user.txt", "list-google.txt"):
        for line in read_list_file(zdir, fn).splitlines():
            s = line.strip().lstrip("^").lower()
            if s and not s.startswith("#"):
                gen.add(s)

    counts: Counter[str] = Counter()
    browsers_seen: list[str] = []

    for bname, btype, path in candidates:
        browsers_seen.append(bname)
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
        tmp.close()
        conn: Optional[sqlite3.Connection] = None
        try:
            shutil.copy2(path, tmp.name)
            conn = sqlite3.connect(tmp.name)
            sql = (
                "SELECT url, visit_count FROM urls WHERE visit_count > 0"
                if btype == "chromium"
                else "SELECT url, visit_count FROM moz_places WHERE visit_count > 0"
            )
            for url, vc in conn.execute(sql):
                try:
                    host = urllib.parse.urlparse(url).hostname
                    if not host:
                        continue
                    host = host.lower().strip(".")
                    parts = host.split(".")
                    if len(parts) >= 2 and not all(p.isdigit() for p in parts):
                        base = ".".join(parts[-2:])
                        counts[base] += vc or 1
                except Exception:
                    continue
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            try:
                os.unlink(tmp.name)
            except Exception:
                pass

    ru_list: list[tuple[str, int]] = []
    other_list: list[tuple[str, int]] = []
    for dom, cnt in counts.most_common(400):
        if dom in excl or dom in gen:
            continue
        if dom.endswith((".ru", ".su", ".rf", ".xn--p1ai", ".by", ".kz")):
            ru_list.append((dom, cnt))
        else:
            other_list.append((dom, cnt))

    return ru_list[:60], other_list[:60], sorted(set(browsers_seen))


def run_diagnostics(zdir: str) -> list[DiagnosticItem]:
    items: list[DiagnosticItem] = []

    # 1. Path Cyrillic & OneDrive
    has_cyr = bool(re.search(r"[а-яА-ЯёЁ]", zdir))
    items.append(
        DiagnosticItem(
            key="path_cyrillic",
            title="Путь к папке Zapret",
            status="warn" if has_cyr else "ok",
            detail=(
                f"Путь содержит кириллицу: {zdir}. Рекомендуется папка вида C:\\zapret"
                if has_cyr
                else f"Путь без кириллицы: {zdir}"
            ),
        )
    )
    onedrive = os.environ.get("OneDrive", "").strip()
    in_onedrive = False
    if onedrive and zdir and zdir.strip():
        try:
            norm_z = os.path.normcase(os.path.abspath(zdir))
            norm_od = os.path.normcase(os.path.abspath(onedrive))
            in_onedrive = norm_z == norm_od or norm_z.startswith(norm_od + os.sep)
        except OSError:
            in_onedrive = False
    items.append(
        DiagnosticItem(
            key="onedrive",
            title="Расположение вне OneDrive",
            status="error" if in_onedrive else "ok",
            detail=(
                "Папка находится внутри OneDrive — это может мешать работе драйвера"
                if in_onedrive
                else "Папка не находится в OneDrive"
            ),
        )
    )

    # 2. WinDivert64.sys
    bin_dir = Path(zdir) / "bin"
    sys_ok = bin_dir.is_dir() and any(bin_dir.glob("*.sys"))
    items.append(
        DiagnosticItem(
            key="windivert_sys",
            title="Драйвер WinDivert64.sys",
            status="ok" if sys_ok else "error",
            detail="Файл драйвера найден в bin\\" if sys_ok else "WinDivert64.sys не найден (проверьте антивирус!)",
        )
    )

    # 3. BFE
    bfe = query_service_state("BFE")
    items.append(
        DiagnosticItem(
            key="bfe",
            title="Base Filtering Engine (BFE)",
            status="ok" if bfe == "RUNNING" else "error",
            detail="Служба фильтрации запущена" if bfe == "RUNNING" else f"Служба BFE в состоянии {bfe} (обязательна для zapret)",
        )
    )

    # 4. System proxy
    proxy_en = 0
    proxy_srv = ""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as k:
            proxy_en, _ = winreg.QueryValueEx(k, "ProxyEnable")
            try:
                proxy_srv, _ = winreg.QueryValueEx(k, "ProxyServer")
            except FileNotFoundError:
                pass
    except Exception:
        pass
    items.append(
        DiagnosticItem(
            key="proxy",
            title="Системный прокси Windows",
            status="warn" if proxy_en == 1 else "ok",
            detail=(
                f"Включён системный прокси: {proxy_srv}. Убедитесь, что он нужен."
                if proxy_en == 1
                else "Системный прокси выключен"
            ),
        )
    )

    # 5. TCP Timestamps
    rc_tcp, out_tcp, _ = _run_cmd(["netsh", "interface", "tcp", "show", "global"], timeout=8, encoding="oem")
    ts_ok = rc_tcp == 0 and bool(
        re.search(r"timestamps\s*:\s*enabled|метки\s+времени.*включен", out_tcp, re.IGNORECASE)
    )
    items.append(
        DiagnosticItem(
            key="tcp_timestamps",
            title="TCP Timestamps (RFC 1323)",
            status="ok" if ts_ok else "warn",
            detail="Включены" if ts_ok else "Отключены — некоторые стратегии могут работать хуже",
            fix_action=None if ts_ok else "tcp_timestamps",
        )
    )

    # 6. AdGuard
    adguard = any(
        (p.info.get("name") or "").lower() == "adguardsvc.exe"
        for p in psutil.process_iter(["name"])
    )
    items.append(
        DiagnosticItem(
            key="adguard",
            title="AdGuard (AdguardSvc.exe)",
            status="warn" if adguard else "ok",
            detail="Обнаружен AdguardSvc.exe — может мешать Discord" if adguard else "Конфликтов с AdGuard не обнаружено",
        )
    )

    # 7. Network drivers/services conflicts + VPN
    _, svc_out, _ = _run_cmd(["sc.exe", "query", "state=", "all"], timeout=10, encoding="oem")
    svc_low = svc_out.lower()

    for key, title, needle, warn_msg in [
        ("killer", "Службы Killer Network", "killer", "Обнаружены службы Killer — возможен конфликт с WinDivert"),
        ("intel_conn", "Intel Connectivity Service", "intel", None),
        ("checkpoint", "Check Point VPN", "trac", None),
        ("smartbyte", "Dell SmartByte", "smartbyte", "Обнаружен SmartByte — рекомендуется отключить в services.msc"),
    ]:
        if key == "intel_conn":
            found = bool(re.search(r"intel.*connectivity.*network", svc_low))
            msg = "Обнаружен Intel Connectivity Network Service — конфликтует с zapret"
        elif key == "checkpoint":
            found = ("tracsrvw" in svc_low) or ("epwd" in svc_low)
            msg = "Обнаружены службы Check Point — конфликтуют с zapret"
        else:
            found = needle in svc_low
            msg = warn_msg or ""
        items.append(
            DiagnosticItem(
                key=key,
                title=title,
                status="error" if found else "ok",
                detail=msg if found else "Не обнаружено",
            )
        )

    # VPN services
    vpn_names = []
    for line in svc_out.splitlines():
        m_svc = re.search(r"(?:SERVICE_NAME|ИМЯ_СЛУЖБЫ)\s*:\s*(.+)", line, re.IGNORECASE)
        if m_svc:
            sname = m_svc.group(1).strip()
            if re.search(r"vpn|happservice|amnezia|wireguard", sname, re.IGNORECASE):
                state = query_service_state(sname)
                vpn_names.append(f"{sname} ({state})")
    items.append(
        DiagnosticItem(
            key="vpn",
            title="VPN-службы в системе",
            status="warn" if vpn_names else "ok",
            detail=(
                "Найдены VPN-службы: "
                + ", ".join(vpn_names)
                + ". Не включайте VPN одновременно с zapret (или используйте split-tunneling)."
                if vpn_names
                else "Сторонних VPN-служб не обнаружено"
            ),
        )
    )

    # 8. Secure DNS (DoH) in Windows 11 registry
    doh_count = 0
    try:
        base_path = r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path) as root_k:
            sub_cnt = winreg.QueryInfoKey(root_k)[0]
            for i in range(sub_cnt):
                sub_name = winreg.EnumKey(root_k, i)
                try:
                    with winreg.OpenKey(root_k, f"{sub_name}\\DohInterfaceSettings\\Doh") as sk:
                        for j in range(winreg.QueryInfoKey(sk)[0]):
                            ip_k = winreg.EnumKey(sk, j)
                            with winreg.OpenKey(sk, ip_k) as ip_key:
                                flags, _ = winreg.QueryValueEx(ip_key, "DohFlags")
                                if int(flags) > 0:
                                    doh_count += 1
                except FileNotFoundError:
                    pass
                # Also check direct DohFlags
                try:
                    with winreg.OpenKey(root_k, sub_name) as sk2:
                        flags, _ = winreg.QueryValueEx(sk2, "DohFlags")
                        if int(flags) > 0:
                            doh_count += 1
                except FileNotFoundError:
                    pass
    except Exception:
        pass

    items.append(
        DiagnosticItem(
            key="doh",
            title="Шифрованный DNS (DoH) в Windows",
            status="ok" if doh_count > 0 else "warn",
            detail=(
                f"Настроен DoH на {doh_count} профилях"
                if doh_count > 0
                else "Системный DoH не настроен (убедитесь, что Secure DNS включён в браузере, например 1.1.1.1 / 9.9.9.9)"
            ),
        )
    )

    # 9. Hosts youtube check
    hosts_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    yt_in_hosts = False
    if hosts_path.is_file():
        htxt = hosts_path.read_text(encoding="utf-8", errors="ignore").lower()
        for line in htxt.splitlines():
            s = line.strip()
            if s and not s.startswith("#") and ("youtube.com" in s or "youtu.be" in s):
                yt_in_hosts = True
                break
    items.append(
        DiagnosticItem(
            key="hosts_yt",
            title="Файл hosts (записи YouTube)",
            status="warn" if yt_in_hosts else "ok",
            detail=(
                "В hosts найдены записи для youtube.com/youtu.be — это может мешать обходу"
                if yt_in_hosts
                else "Конфликтующих записей YouTube в hosts нет"
            ),
        )
    )

    # 10. WinDivert orphan, health & Conflicting bypasses
    winws_running = len(get_winws_pids()) > 0
    wd_state = query_service_state("WinDivert")
    orphan = (not winws_running) and wd_state in ("RUNNING", "STOP_PENDING")
    items.append(
        DiagnosticItem(
            key="windivert_orphan",
            title="Состояние драйвера WinDivert",
            status="warn" if orphan else "ok",
            detail=(
                f"winws2.exe не запущен, но служба WinDivert в состоянии {wd_state}"
                if orphan
                else f"Состояние WinDivert: {wd_state}"
            ),
            fix_action="remove_windivert" if orphan else None,
        )
    )

    from . import windivert_guard

    wd_health = windivert_guard.check_windivert_health()
    if wd_health.stuck_stop_pending:
        health_detail = (
            f"{wd_health.detail} {wd_health.advice}".strip()
            if wd_health.advice
            else wd_health.detail
        )
        items.append(
            DiagnosticItem(
                key="windivert_health",
                title="Здоровье драйвера WinDivert",
                status="warn",
                detail=health_detail,
                fix_action=None,
            )
        )
    else:
        items.append(
            DiagnosticItem(
                key="windivert_health",
                title="Здоровье драйвера WinDivert",
                status="ok",
                detail=wd_health.detail or f"Состояние: {wd_health.state}",
                fix_action=None,
            )
        )

    found_conflicts = [s for s in CONFLICTING_SERVICES if query_service_state(s) != "NOT_INSTALLED"]
    items.append(
        DiagnosticItem(
            key="conflicts",
            title="Конфликтующие обходы DPI",
            status="error" if found_conflicts else "ok",
            detail=(
                f"Найдены конфликтующие службы: {', '.join(found_conflicts)}"
                if found_conflicts
                else "Конфликтующих DPI-служб (GoodbyeDPI и др.) не найдено"
            ),
            fix_action="remove_conflicts" if found_conflicts else None,
            fix_data=found_conflicts,
        )
    )

    svc_state_now = query_service_state("zapret")
    _, svc_img = get_service_registry_info()
    svc_dir = _extract_service_zapret_dir(svc_img) if svc_state_now != "NOT_INSTALLED" else ""
    acl_check_dir = svc_dir or zdir
    if svc_state_now != "NOT_INSTALLED" and not _is_system_service_dir(acl_check_dir):
        items.append(
            DiagnosticItem(
                key="service_acl",
                title="Защита прав папки службы (ACL)",
                status="warn",
                detail=(
                    f"Служба zapret (SYSTEM) ссылается на пользовательскую папку {acl_check_dir}. "
                    "Переустановите службу для изоляции в ProgramData."
                ),
                fix_action=None,
            )
        )
    elif _is_system_service_dir(acl_check_dir):
        acl_risky, acl_detail = check_service_acl_risky(acl_check_dir)
        items.append(
            DiagnosticItem(
                key="service_acl",
                title="Защита прав папки службы (ACL)",
                status="warn" if acl_risky else "ok",
                detail=acl_detail,
                fix_action="harden_acl" if acl_risky else None,
            )
        )
    else:
        items.append(
            DiagnosticItem(
                key="service_acl",
                title="Защита прав папки службы (ACL)",
                status="ok",
                detail="Портативная папка свободно удаляется; при установке служба изолируется в ProgramData",
                fix_action=None,
            )
        )

    return items


def remove_conflicting_services(names: list[str]) -> tuple[bool, str]:
    if not is_admin():
        return False, "Нужны права администратора."
    done = []
    for name in names:
        _run_cmd(["net", "stop", name], timeout=10, encoding="oem")
        rc, _, _ = _run_cmd(["sc.exe", "delete", name], timeout=10, encoding="oem")
        done.append(f"{name}: {'удалена' if rc == 0 else 'ошибка'}")
    for drv in ("WinDivert", "WinDivert14"):
        _run_cmd(["net", "stop", drv], timeout=10, encoding="oem")
        _run_cmd(["sc.exe", "delete", drv], timeout=10, encoding="oem")
    return True, "; ".join(done)


def clear_discord_cache() -> tuple[bool, str]:
    appdata = os.environ.get("APPDATA", "")
    variants = [
        ("Discord.exe", "Discord", os.path.join(appdata, "discord")),
        ("DiscordPTB.exe", "Discord PTB", os.path.join(appdata, "discordptb")),
        ("DiscordCanary.exe", "Discord Canary", os.path.join(appdata, "discordcanary")),
        ("DiscordDevelopment.exe", "Discord Dev", os.path.join(appdata, "discorddevelopment")),
    ]
    found_any = False
    logs: list[str] = []
    for proc_name, label, base_dir in variants:
        if not os.path.isdir(base_dir):
            continue
        found_any = True
        _run_cmd(["taskkill.exe", "/IM", proc_name, "/F"], timeout=8, encoding="oem")
        for sub in ("Cache", "Code Cache", "GPUCache"):
            target = os.path.join(base_dir, sub)
            if os.path.isdir(target):
                try:
                    shutil.rmtree(target)
                    logs.append(f"{label}/{sub}: очищен")
                except Exception as exc:
                    logs.append(f"{label}/{sub}: ошибка ({exc})")
    if not found_any:
        return False, "Установленный клиент Discord в %APPDATA% не найден."
    return True, "\n".join(logs) if logs else "Кэш Discord уже пуст."


def _http_get_bytes(
    url: str,
    timeout: int = 12,
    extra_headers: Optional[dict[str, str]] = None,
    require_trusted_host: bool = True,
) -> bytes:
    if require_trusted_host and not is_trusted_download_url(url):
        raise ValueError(f"Загрузка разрешена только с доверенных HTTPS-доменов GitHub: {url}")

    headers = {"Cache-Control": "no-cache", "User-Agent": "Zapret2Manager"}
    if extra_headers:
        headers.update(extra_headers)

    handlers: list[Any] = [_TrustedRedirectHandler()] if require_trusted_host else []
    try:
        req = urllib.request.Request(url, headers=headers)
        opener = urllib.request.build_opener(*handlers)
        with opener.open(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.URLError as exc:
        if "ненадёжный редирект" in str(exc):
            raise
    except Exception:
        pass

    # Build a fresh Request because opener state may vary on proxy failures
    req_direct = urllib.request.Request(url, headers=headers)
    direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), *handlers)
    with direct_opener.open(req_direct, timeout=timeout) as resp:
        return resp.read()


def parse_version_key(ver: str) -> tuple[tuple[int, int, str], ...]:
    cleaned = ver.strip().lstrip("vV")
    parts: list[tuple[int, int, str]] = []
    for chunk in re.split(r"[._-]+", cleaned):
        if not chunk:
            continue
        m = re.fullmatch(r"(\d+)([a-zA-Z]*)", chunk)
        if m:
            num = int(m.group(1))
            suffix = m.group(2).lower()
            # Release without suffix (2.0.1) ranks higher than pre-release suffix (2.0.1b)
            parts.append((num, 1 if not suffix else 0, suffix))
        else:
            parts.append((-1, 0, chunk.lower()))
    return tuple(parts)


def is_newer_version(remote: str, local: str) -> bool:
    rem = remote.strip()
    loc = local.strip()
    if not rem:
        return False
    if not loc or loc == "?":
        return True
    return parse_version_key(rem) > parse_version_key(loc)


def get_latest_release_info(zdir: str) -> ReleaseInfo:
    local_ver = get_local_version(zdir)
    try:
        remote_ver = _http_get_bytes(GITHUB_VERSION_URL, timeout=8).decode("utf-8", errors="ignore").strip()
    except Exception as exc:
        return ReleaseInfo(
            local_version=local_ver,
            remote_version="",
            update_available=False,
            release_url="",
            zip_url="",
            error=f"Ошибка проверки обновлений: {exc}",
        )

    if not remote_ver or not re.fullmatch(r"[0-9A-Za-z._-]+", remote_ver):
        return ReleaseInfo(
            local_version=local_ver,
            remote_version="",
            update_available=False,
            release_url="",
            zip_url="",
            error="Не удалось прочитать корректный номер версии на GitHub.",
        )

    rel_url = f"{GITHUB_RELEASE_URL}{remote_ver}"
    zip_url = GITHUB_ZIP_FALLBACK_TEMPLATE.format(ver=remote_ver)
    zip_sha256 = ""
    notes = ""

    try:
        api_raw = _http_get_bytes(
            GITHUB_API_LATEST_URL,
            timeout=8,
            extra_headers={"Accept": "application/vnd.github+json"},
        )
        data = json.loads(api_raw.decode("utf-8", errors="ignore"))
        tag = str(data.get("tag_name") or "").strip()
        if tag and re.fullmatch(r"[0-9A-Za-z._-]+", tag):
            if is_newer_version(tag, remote_ver):
                remote_ver = tag
            cand_rel_url = str(data.get("html_url") or "")
            if is_trusted_release_url(cand_rel_url):
                rel_url = cand_rel_url
            notes = str(data.get("body") or "")[:1500]
            for asset in data.get("assets", []):
                name = str(asset.get("name") or "").lower()
                dl = str(asset.get("browser_download_url") or "")
                if name.endswith(".zip") and is_trusted_download_url(
                    dl, repo_prefix="Flowseal/zapret-discord-youtube"
                ):
                    zip_url = dl
                    dig = str(asset.get("digest") or "").strip()
                    m_dig = re.fullmatch(r"sha256:([0-9a-fA-F]{64})", dig, re.IGNORECASE)
                    if m_dig:
                        zip_sha256 = m_dig.group(1).lower()
                    break
    except Exception:
        pass

    return ReleaseInfo(
        local_version=local_ver,
        remote_version=remote_ver,
        update_available=is_newer_version(remote_ver, local_ver),
        release_url=rel_url,
        zip_url=zip_url,
        sha256=zip_sha256,
        release_notes=notes,
    )


def _extract_zip_checked(zip_path: Path, extract_dir: Path) -> Path:
    extract_resolved = extract_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"Архив повреждён (файл {bad}).")
        for member in zf.infolist():
            dest = (extract_resolved / member.filename).resolve()
            if dest != extract_resolved and extract_resolved not in dest.parents:
                raise ValueError(f"Небезопасный путь в архиве: {member.filename}")
        zf.extractall(extract_resolved)
    return extract_resolved


def _safe_extract_zip(zip_path: Path, extract_dir: Path) -> Path:
    extract_resolved = _extract_zip_checked(zip_path, extract_dir)

    if validate_zapret_dir(str(extract_resolved)):
        return extract_resolved
    for cand in sorted(extract_resolved.rglob("service.bat")):
        parent = cand.parent
        if validate_zapret_dir(str(parent)):
            return parent
    raise ValueError("В скачанном архиве не найдена структура Zapret 2.0 (service.bat / bin\\winws2.exe / lists).")


def _restore_tree_best_effort(src_dir: Path, dst_dir: Path) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_dir):
        rel = Path(root).relative_to(src_dir)
        cur_dst = dst_dir / rel
        try:
            cur_dst.mkdir(parents=True, exist_ok=True)
        except OSError:
            continue
        for d in dirs:
            try:
                (cur_dst / d).mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
        for fn in files:
            src_file = Path(root) / fn
            dst_file = cur_dst / fn
            try:
                shutil.copy2(src_file, dst_file)
            except OSError:
                pass


def apply_zapret_archive(
    zdir: str,
    zip_path: Path,
    status_cb: Optional[Callable[[str], None]] = None,
    manage_service: bool = True,
) -> tuple[bool, str]:
    target = Path(zdir)
    if not validate_zapret_dir(zdir):
        return False, "Целевая папка Zapret 2.0.0 не найдена или некорректна."

    def _emit(msg: str) -> None:
        if status_cb:
            status_cb(msg)

    prev_strategy, _ = get_service_registry_info()
    was_installed = manage_service and (query_service_state("zapret") != "NOT_INSTALLED")
    if was_installed and not is_admin():
        return False, "Для обновления работающей службы Zapret нужны права администратора."

    tmp_path = _create_secure_staging_dir(prefix="zapret_upd_")
    try:
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir(parents=True, exist_ok=True)
        _emit("Распаковка и проверка архива...")
        try:
            src_root = _safe_extract_zip(zip_path, stage_dir)
        except Exception as exc:
            return False, f"Ошибка распаковки обновления: {exc}"

        # Snapshot user files and settings
        user_lists: dict[str, bytes] = {}
        for fn in ("list-exclude-user.txt", "list-general-user.txt", "ipset-exclude-user.txt"):
            p = target / "lists" / fn
            if p.is_file():
                user_lists[fn] = p.read_bytes()

        yt_ws_bytes = (target / "utils" / "youtube_ws.enabled").read_bytes() if (target / "utils" / "youtube_ws.enabled").is_file() else None
        gf_bytes = (target / "utils" / "game_filter.enabled").read_bytes() if (target / "utils" / "game_filter.enabled").is_file() else None
        chk_upd_was_enabled = (target / "utils" / "check_updates.enabled").is_file()
        chk_upd_bytes = (target / "utils" / "check_updates.enabled").read_bytes() if chk_upd_was_enabled else None
        prev_ipset_mode, _, _ = get_ipset_info(zdir)
        prev_ipset_bytes = (target / "lists" / "ipset-all.txt").read_bytes() if (target / "lists" / "ipset-all.txt").is_file() else None
        prev_ipset_bak_bytes = (target / "lists" / "ipset-all.txt.backup").read_bytes() if (target / "lists" / "ipset-all.txt.backup").is_file() else None
        vbs_bytes = (target / "Zapret Manager.vbs").read_bytes() if (target / "Zapret Manager.vbs").is_file() else None

        rollback_dir = tmp_path / "rollback"
        _emit("Создание резервной копии текущей версии...")
        shutil.copytree(target, rollback_dir)

        with _SERVICE_LOCK:
            if manage_service and (was_installed or get_winws_pids()):
                _emit("Остановка службы zapret и winws2.exe...")
                _stop_zapret_for_mutation(stop_drivers=True)

            _emit("Установка новых файлов Zapret...")
            try:
                for old_bat in target.glob("*.bat"):
                    old_bat.unlink()
                for sub in ("bin", "lua", "utils", "lists"):
                    sub_dst = target / sub
                    if sub_dst.exists():
                        shutil.rmtree(sub_dst)
                for item in src_root.iterdir():
                    dst_item = target / item.name
                    if item.is_dir():
                        shutil.copytree(item, dst_item, dirs_exist_ok=True)
                    else:
                        shutil.copy2(item, dst_item)

                # Restore user lists and settings
                (target / "lists").mkdir(parents=True, exist_ok=True)
                for fn, raw in user_lists.items():
                    (target / "lists" / fn).write_bytes(raw)

                (target / "utils").mkdir(parents=True, exist_ok=True)
                if yt_ws_bytes is not None:
                    (target / "utils" / "youtube_ws.enabled").write_bytes(yt_ws_bytes)
                if gf_bytes is not None:
                    (target / "utils" / "game_filter.enabled").write_bytes(gf_bytes)

                chk_dst = target / "utils" / "check_updates.enabled"
                if chk_upd_was_enabled and chk_upd_bytes is not None:
                    chk_dst.write_bytes(chk_upd_bytes)
                elif not chk_upd_was_enabled and chk_dst.exists():
                    chk_dst.unlink()

                if vbs_bytes is not None:
                    (target / "Zapret Manager.vbs").write_bytes(vbs_bytes)

                # Preserve user's IPSet mode while keeping fresh release list in ipset-all.txt.backup
                new_ipset_mode, _, _ = get_ipset_info(zdir)
                ipset_file = target / "lists" / "ipset-all.txt"
                ipset_backup = target / "lists" / "ipset-all.txt.backup"
                if new_ipset_mode == "loaded" and ipset_file.is_file():
                    shutil.copy2(ipset_file, ipset_backup)
                elif not ipset_backup.is_file():
                    if prev_ipset_bak_bytes is not None:
                        ipset_backup.write_bytes(prev_ipset_bak_bytes)
                    elif prev_ipset_mode == "loaded" and prev_ipset_bytes is not None:
                        ipset_backup.write_bytes(prev_ipset_bytes)
                if prev_ipset_mode in ("none", "any", "loaded") and prev_ipset_mode != new_ipset_mode:
                    set_ipset_mode(zdir, prev_ipset_mode)

            except Exception as exc:
                _emit("Ошибка записи — откат к предыдущей версии...")
                for item in list(target.iterdir()):
                    if item.is_dir():
                        shutil.rmtree(item, ignore_errors=True)
                    else:
                        try:
                            item.unlink()
                        except OSError:
                            pass
                _restore_tree_best_effort(rollback_dir, target)
                if manage_service and was_installed:
                    try:
                        resume_service()
                    except Exception:
                        pass
                return False, f"Обновление отменено (выполнен откат): {exc}"
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)

    new_ver = get_local_version(zdir)
    if manage_service and was_installed:
        _emit("Переустановка службы zapret...")
        available = list_strategies(zdir)
        chosen_bat = f"{prev_strategy}.bat" if prev_strategy and f"{prev_strategy}.bat" in available else (
            "general.bat" if "general.bat" in available else (available[0] if available else "")
        )
        if not chosen_bat:
            return False, f"Файлы обновлены до {new_ver}, но не найден .bat-файл для запуска службы."
        ok_inst, msg_inst = install_service(zdir, chosen_bat)
        if not ok_inst:
            return False, f"Файлы обновлены до {new_ver}, но служба не запустилась: {msg_inst}"
        fallback_note = ""
        if prev_strategy and chosen_bat != f"{prev_strategy}.bat":
            fallback_note = f" (стратегия «{prev_strategy}» отсутствует в новой версии, выбрана {chosen_bat})"
        return True, f"Zapret обновлён до версии {new_ver}{fallback_note}. Пользовательские списки, настройки и служба сохранены и запущены."

    return True, f"Zapret обновлён до версии {new_ver}. Пользовательские списки и настройки сохранены."


def download_and_update_zapret(
    zdir: str,
    release: ReleaseInfo,
    status_cb: Optional[Callable[[str], None]] = None,
) -> tuple[bool, str]:
    if not release.zip_url:
        return False, "Не указана ссылка на ZIP-архив релиза."
    if not is_trusted_download_url(release.zip_url, repo_prefix="Flowseal/zapret-discord-youtube"):
        return False, "Отклонена ссылка на ZIP-архив с недоверенного домена или чужого репозитория."
    if status_cb:
        status_cb(f"Скачивание релиза {release.remote_version}...")
    try:
        payload = _http_get_bytes(release.zip_url, timeout=60, require_trusted_host=True)
    except Exception as exc:
        return False, f"Не удалось скачать архив обновления: {exc}"

    if len(payload) < 1024 or not payload.startswith(b"PK"):
        return False, "Скачанный файл не является корректным ZIP-архивом."
    if release.sha256 and not verify_sha256_bytes(payload, release.sha256):
        return False, "Контрольная сумма SHA-256 архива Zapret не совпала! Обновление отменено."

    dl_stage = _create_secure_staging_dir(prefix="zapret_dl_")
    tmp_zip = dl_stage / "release.zip"
    try:
        tmp_zip.write_bytes(payload)
        return apply_zapret_archive(zdir, tmp_zip, status_cb=status_cb, manage_service=True)
    finally:
        shutil.rmtree(dl_stage, ignore_errors=True)


def update_ipset_list(zdir: str) -> tuple[bool, str]:
    list_file = Path(zdir) / "lists" / "ipset-all.txt"
    backup_file = Path(zdir) / "lists" / "ipset-all.txt.backup"
    list_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        content = _http_get_bytes(GITHUB_IPSET_URL, timeout=15).decode("utf-8", errors="ignore")
        if not content.strip():
            return False, "Получен пустой список IPSet."
        list_file.write_text(content, encoding="utf-8")
        _invalidate_ipset_cache(list_file)
        shutil.copy2(list_file, backup_file)
        lines_cnt = len([l for l in content.splitlines() if l.strip()])
        return True, f"Список ipset-all.txt обновлён ({lines_cnt} записей, режим «loaded»)."
    except Exception as exc:
        return False, f"Не удалось скачать ipset-service.txt: {exc}"


def validate_hosts_lines(raw_text: str) -> tuple[list[str], list[str]]:
    valid: list[str] = []
    rejected: list[str] = []
    for raw_line in raw_text.splitlines():
        line_no_comment = raw_line.split("#", 1)[0].strip()
        if not line_no_comment:
            continue
        tokens = line_no_comment.split()
        if len(tokens) < 2:
            rejected.append(line_no_comment)
            continue

        ip_tok, host_toks = tokens[0], tokens[1:]
        try:
            ip_obj = ipaddress.ip_address(ip_tok)
        except ValueError:
            rejected.append(line_no_comment)
            continue
        if (
            ip_obj.is_unspecified
            or ip_obj.is_multicast
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_private
        ):
            rejected.append(line_no_comment)
            continue

        hosts_ok = True
        norm_hosts: list[str] = []
        for h in host_toks:
            hl = h.strip().lower().rstrip(".")
            if not hl or not _HOST_LABEL_RE.fullmatch(hl):
                hosts_ok = False
                break
            if any(hl == suf or hl.endswith("." + suf) for suf in PROTECTED_HOSTS_SUFFIXES):
                hosts_ok = False
                break
            norm_hosts.append(hl)

        if not hosts_ok or not norm_hosts:
            rejected.append(line_no_comment)
            continue
        valid.append(f"{ip_obj} {' '.join(norm_hosts)}")
    return valid, rejected


def check_hosts_status() -> tuple[bool, str, str]:
    hosts_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    try:
        remote_txt = _http_get_bytes(
            f"{GITHUB_HOSTS_URL}?t={int(time.time())}",
            timeout=10,
            require_trusted_host=True,
        ).decode("utf-8", errors="ignore")
    except Exception as exc:
        return False, f"Не удалось загрузить эталонный файл hosts с GitHub: {exc}", ""

    valid_lines, rejected_lines = validate_hosts_lines(remote_txt)
    if not valid_lines:
        return False, "Эталонный hosts пуст или не содержит допустимых безопасных записей.", ""

    local_txt = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.is_file() else ""
    existing = {
        " ".join(l.split("#", 1)[0].split()).lower()
        for l in local_txt.splitlines()
        if l.split("#", 1)[0].strip()
    }
    missing = [l for l in valid_lines if l.lower() not in existing]
    if not missing:
        note = f" (отфильтровано небезопасных: {len(rejected_lines)})" if rejected_lines else ""
        return True, f"Системный файл hosts актуален (записи из репозитория присутствуют){note}.", remote_txt
    note = f", отфильтровано небезопасных: {len(rejected_lines)}" if rejected_lines else ""
    return True, f"Файл hosts устарел или неполный (отсутствует строк: {len(missing)}{note}).", remote_txt


def apply_hosts_missing_lines(remote_txt: str) -> tuple[bool, str]:
    if not is_admin():
        return False, "Для изменения системного файла hosts нужны права администратора."
    valid_lines, rejected_lines = validate_hosts_lines(remote_txt)
    if not valid_lines:
        return False, "Не найдено ни одной валидной и безопасной записи hosts для добавления."

    hosts_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    backup_path = hosts_path.with_name("hosts.zapret-backup")
    hosts_path.parent.mkdir(parents=True, exist_ok=True)
    local_txt = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.is_file() else ""
    if hosts_path.is_file() and not backup_path.exists():
        shutil.copy2(hosts_path, backup_path)

    existing = {
        " ".join(l.split("#", 1)[0].split()).lower()
        for l in local_txt.splitlines()
        if l.split("#", 1)[0].strip()
    }
    to_add = [l for l in valid_lines if l.lower() not in existing]
    if not to_add:
        return True, "Все допустимые записи уже присутствуют в hosts."

    addition = "\n# Added by Zapret 2.0 Manager\n" + "\n".join(to_add) + "\n"
    with hosts_path.open("a", encoding="utf-8") as f:
        if local_txt and not local_txt.endswith("\n"):
            f.write("\n")
        f.write(addition)
    rej_note = f" Отклонено небезопасных строк: {len(rejected_lines)}." if rejected_lines else ""
    return True, f"Добавлено {len(to_add)} записей в hosts (резервная копия: hosts.zapret-backup).{rej_note}"


def run_quick_connectivity_test(zdir: str) -> list[ConnectivityResult]:
    targets: list[tuple[str, str]] = [
        ("YouTube", "https://www.youtube.com"),
        ("YouTube CDN", "https://i.ytimg.com"),
        ("Discord", "https://discord.com"),
        ("Discord Gateway", "https://gateway.discord.gg"),
        ("Google", "https://www.google.com"),
        ("GitHub", "https://github.com"),
        ("Cloudflare", "https://www.cloudflare.com"),
    ]
    user_domains = [
        l.strip().lstrip("^")
        for l in read_list_file(zdir, "list-general-user.txt").splitlines()
        if l.strip() and not l.strip().startswith("#") and l.strip() != "domain.example.abc"
    ]
    for dom in user_domains[:6]:
        targets.append((dom, f"https://{dom}"))

    from . import site_probe

    def _probe(name: str, url: str) -> ConnectivityResult:
        res = site_probe.probe_url_staged(
            url,
            name=name,
            min_bytes=36864,
            timeout=5.0,
            check_quic=False,
            require_min_bytes=False,
        )
        if res.ok:
            detail = f"Доступен ({res.total_ms:.0f} мс)"
        elif res.failed_stage:
            detail = f"Этап {res.failed_stage}: {res.detail}"
        else:
            detail = res.detail or "Таймаут / ошибка"
        return ConnectivityResult(
            name=name,
            url=url,
            http_code=res.http_code,
            time_sec=res.total_ms / 1000.0,
            ok=res.ok,
            detail=detail,
        )

    results: list[ConnectivityResult] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(_probe, n, u): idx for idx, (n, u) in enumerate(targets)}
        ordered: dict[int, ConnectivityResult] = {}
        for fut in as_completed(futs):
            ordered[futs[fut]] = fut.result()
        for i in range(len(targets)):
            results.append(ordered[i])
    return results


def _remove_zapret_service_only() -> tuple[bool, str]:
    """Stop zapret service and delete only the zapret service entry, keeping WinDivert resident."""
    with _SERVICE_LOCK:
        if query_service_state("zapret") == "NOT_INSTALLED":
            return True, "Служба zapret не была установлена."
        _stop_zapret_for_mutation(stop_drivers=False)
        rc, out, err = _run_cmd(["sc.exe", "delete", "zapret"], timeout=10, encoding="oem")
        if rc != 0:
            combined = f"{out}\n{err}".lower()
            if "1060" not in combined and "does not exist" not in combined and "не установлена" not in combined:
                return False, f"Не удалось удалить службу zapret перед тестом: {err or out}"
        final_state = _wait_service_state("zapret", ("NOT_INSTALLED",), timeout_sec=6.0)
        if final_state != "NOT_INSTALLED":
            return False, f"Служба zapret не перешла в состояние NOT_INSTALLED (текущее: {final_state})."
        return True, "Служба zapret временно удалена для теста."


def parse_ps1_best_strategy(result_file: Path, available_strategies: list[str]) -> Optional[str]:
    """Extract and validate 'Best strategy: <file.bat>' strictly against available_strategies."""
    if not result_file.is_file() or not available_strategies:
        return None
    try:
        text = result_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None

    candidate = ""
    for line in text.splitlines():
        m = re.match(r"^\s*Best strategy:\s*(.+?)\s*$", line, re.IGNORECASE)
        if m:
            candidate = m.group(1).strip()

    if not candidate or candidate.lower() in ("none", "null", "n/a", "-"):
        return None
    if any(sep in candidate for sep in ("/", "\\", "..")):
        return None

    exact = {s: s for s in available_strategies}
    if candidate in exact:
        return exact[candidate]
    lower_map = {s.lower(): s for s in available_strategies}
    return lower_map.get(candidate.lower())


def find_new_ps1_result_file(
    run_dir: Path,
    before_files: set[str] | dict[str, float],
    started_ts: float,
) -> Optional[Path]:
    """Return the newest test_results_*.txt created or modified during the current test run."""
    results_dir = run_dir / "utils" / "test results"
    if not results_dir.is_dir():
        return None
    candidates: list[tuple[float, Path]] = []
    is_map = isinstance(before_files, dict)
    for p in results_dir.glob("test_results_*.txt"):
        if not p.is_file():
            continue
        try:
            mtime = p.stat().st_mtime
        except OSError:
            continue
        if is_map:
            prev_mtime = before_files.get(p.name)
            is_new = (prev_mtime is None) or (mtime > prev_mtime)
        else:
            is_new = (p.name not in before_files) or (mtime >= started_ts - 1.0)
        if is_new:
            candidates.append((mtime, p))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def run_ps1_tests_and_reinstall(
    zdir: str,
    previous_strategy: str = "",
    auto_install_best: bool = True,
) -> tuple[bool, Optional[str], str]:
    """Temporarily remove zapret service, run test zapret.ps1, then install best (or restore previous) strategy."""
    if not is_admin():
        return False, None, "Для полного теста стратегий PowerShell нужны права администратора."
    if not validate_zapret_dir(zdir):
        return False, None, "Указана некорректная папка Zapret 2.0.0."

    run_dir = zdir
    if not _is_system_service_dir(zdir):
        ok_sync, safe_zdir, err_sync = sync_zapret_to_system_service_dir(zdir)
        if not ok_sync:
            return False, None, err_sync
        run_dir = safe_zdir

    ps_script = Path(run_dir) / "utils" / "test zapret.ps1"
    if not ps_script.is_file():
        return False, None, f"Скрипт тестов не найден: {ps_script}"

    available = list_strategies(zdir)
    prev_bat = ""
    if previous_strategy and previous_strategy in available:
        prev_bat = previous_strategy
    else:
        active_stem, _ = get_service_registry_info()
        if active_stem:
            cand = active_stem if active_stem.lower().endswith(".bat") else f"{active_stem}.bat"
            if cand in available:
                prev_bat = cand

    if query_service_state("zapret") != "NOT_INSTALLED":
        ok_rm, err_rm = _remove_zapret_service_only()
        if not ok_rm:
            return False, None, err_rm

    results_dir = Path(run_dir) / "utils" / "test results"
    before_files: dict[str, float] = {}
    if results_dir.is_dir():
        for p in results_dir.glob("test_results_*.txt"):
            if p.is_file():
                try:
                    before_files[p.name] = p.stat().st_mtime
                except OSError:
                    continue
    started_ts = time.time()

    creationflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010) if sys.platform == "win32" else 0
    try:
        proc = subprocess.Popen(
            [
                _system_exe("powershell.exe"),
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ps_script),
            ],
            cwd=run_dir,
            creationflags=creationflags,
        )
    except OSError as exc:
        if prev_bat:
            ok_r, msg_r = install_service(zdir, prev_bat)
            return False, prev_bat if ok_r else None, f"Не удалось запустить PowerShell: {exc}. {msg_r}"
        return False, None, f"Не удалось запустить PowerShell: {exc}"

    proc.wait()

    result_file = find_new_ps1_result_file(Path(run_dir), before_files, started_ts)
    best_bat = parse_ps1_best_strategy(result_file, available) if result_file is not None else None

    if best_bat and auto_install_best:
        ok_i, msg_i = install_service(zdir, best_bat)
        return (
            ok_i,
            best_bat if ok_i else None,
            f"Полный тест завершён. Лучшая стратегия: «{Path(best_bat).stem}». {msg_i}",
        )
    if prev_bat:
        ok_r, msg_r = install_service(zdir, prev_bat)
        return (
            ok_r,
            prev_bat if ok_r else None,
            f"Тест завершён без выбора новой стратегии — восстановлена прежняя («{Path(prev_bat).stem}»). {msg_r}",
        )
    return True, None, "Окно полного теста PowerShell закрыто. Новый отчёт с лучшей стратегией не найден."


def launch_ps1_tests(zdir: str) -> tuple[bool, str]:
    run_dir = zdir
    if is_admin() and not _is_system_service_dir(zdir):
        ok_sync, safe_zdir, err_sync = sync_zapret_to_system_service_dir(zdir)
        if not ok_sync:
            return False, err_sync
        run_dir = safe_zdir
    ps_script = Path(run_dir) / "utils" / "test zapret.ps1"
    if not ps_script.is_file():
        return False, f"Скрипт тестов не найден: {ps_script}"
    rc = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas" if not is_admin() else "open",
        _system_exe("powershell.exe"),
        f'-NoProfile -ExecutionPolicy Bypass -File "{ps_script}"',
        run_dir,
        1,
    )
    if rc > 32:
        return True, "Окно полного тестирования PowerShell (test zapret.ps1) запущено."
    return False, f"Не удалось запустить PowerShell (код {rc})."


def copy_zapret_to_safe_dir(
    src_zdir: str,
    dst_dir: Optional[str] = None,
) -> tuple[bool, str, str]:
    """Copy Zapret 2.0.0 to a safe non-Cyrillic/non-OneDrive path, preserving user lists."""
    src = Path(src_zdir)
    dst = Path(dst_dir) if dst_dir else SAFE_SYSTEM_ZAPRET_DIR
    if not validate_zapret_dir(str(src)):
        return False, str(dst), "Исходная папка Zapret 2.0.0 некорректна."

    try:
        if src.resolve() == dst.resolve():
            return True, str(dst), "Zapret уже находится в безопасной папке."
    except OSError:
        pass

    user_list_names = (
        "list-exclude-user.txt",
        "list-general-user.txt",
        "ipset-exclude-user.txt",
    )
    preserved: dict[str, bytes] = {}
    if dst.is_dir():
        for uname in user_list_names:
            upath = dst / "lists" / uname
            if upath.is_file():
                raw = upath.read_bytes()
                txt = raw.decode("utf-8", errors="ignore").strip()
                if txt and txt not in (
                    "domain.example.abc",
                    "# Never leave this file empty\ndomain.example.abc",
                    "203.0.113.113/32",
                ):
                    preserved[uname] = raw

    try:
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, dirs_exist_ok=True)
        for uname, raw in preserved.items():
            (dst / "lists" / uname).write_bytes(raw)
        resolved_dst = dst.resolve()
        if is_admin() and resolved_dst == SAFE_SYSTEM_ZAPRET_DIR.resolve():
            harden_service_directory_acl(str(resolved_dst), whole_dir=True)
        return True, str(resolved_dst), f"Zapret 2.0.0 скопирован в безопасную папку: {dst}"
    except Exception as exc:
        return False, str(dst), f"Не удалось скопировать Zapret в {dst}: {exc}"


# ------------------------------------------------------------------ Windows 11 DoH
DOH_PROVIDERS: dict[str, tuple[str, tuple[str, str], str]] = {
    "cloudflare": ("Cloudflare (1.1.1.1)", ("1.1.1.1", "1.0.0.1"), "https://cloudflare-dns.com/dns-query"),
    "adguard": ("AdGuard DNS (94.140.14.14)", ("94.140.14.14", "94.140.15.15"), "https://dns.adguard-dns.com/dns-query"),
    "quad9": ("Quad9 (9.9.9.9)", ("9.9.9.9", "149.112.112.112"), "https://dns.quad9.net/dns-query"),
    "google": ("Google (8.8.8.8)", ("8.8.8.8", "8.8.4.4"), "https://dns.google/dns-query"),
}


def configure_windows_doh(provider: str = "cloudflare") -> tuple[bool, str]:
    if not is_admin():
        return False, "Для настройки системного DNS (DoH) нужны права администратора."
    key = provider.lower().strip()
    if key not in DOH_PROVIDERS:
        return False, f"Неизвестный DNS-провайдер: {provider}"

    label, (ip1, ip2), tpl = DOH_PROVIDERS[key]
    ps_script = f"""
$ErrorActionPreference = 'Stop'
$adapters = @(Get-NetIPConfiguration | Where-Object {{ $_.NetAdapter.Status -eq 'Up' -and $_.IPv4DefaultGateway }})
if ($adapters.Count -eq 0) {{ throw 'Не найдено активных сетевых адаптеров с интернетом.' }}
foreach ($ip in @('{ip1}', '{ip2}')) {{
    $existing = Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue
    if ($existing) {{
        Set-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate '{tpl}' -AutoUpgrade $true -AllowFallbackToUdp $true | Out-Null
    }} else {{
        Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate '{tpl}' -AutoUpgrade $true -AllowFallbackToUdp $true | Out-Null
    }}
}}
$names = @()
foreach ($a in $adapters) {{
    Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -ServerAddresses @('{ip1}', '{ip2}')
    $names += $a.InterfaceAlias
}}
ipconfig /flushdns | Out-Null
Write-Output ($names -join ', ')
"""
    rc, out, err = _run_cmd(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        timeout=20,
        encoding="oem",
    )
    if rc == 0:
        return True, f"Шифрованный DNS (DoH) {label} включён на адаптерах: {out or 'активных'}."
    return False, f"Не удалось настроить DoH: {err or out}"


def reset_windows_dns_dhcp() -> tuple[bool, str]:
    if not is_admin():
        return False, "Для сброса DNS нужны права администратора."
    ps_script = """
$ErrorActionPreference = 'Stop'
$adapters = @(Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' -and $_.IPv4DefaultGateway })
if ($adapters.Count -eq 0) { throw 'Не найдено активных сетевых адаптеров.' }
$names = @()
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -ResetServerAddresses
    $names += $a.InterfaceAlias
}
ipconfig /flushdns | Out-Null
Write-Output ($names -join ', ')
"""
    rc, out, err = _run_cmd(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        timeout=20,
        encoding="oem",
    )
    if rc == 0:
        return True, f"DNS сброшен на автоматический (DHCP) для адаптеров: {out or 'активных'}."
    return False, f"Не удалось сбросить DNS: {err or out}"


# ------------------------------------------------------------------ Auto-Strategy Benchmark
@dataclass
class StrategyBenchResult:
    bat_name: str
    ok_count: int
    total_count: int
    avg_ms: int
    details: str


QUICK_BENCH_PREFERENCE: tuple[str, ...] = (
    "general (FAKE TLS AUTO ALT3).bat",
    "general (FAKE TLS AUTO ALT4).bat",
    "general (FAKE TLS AUTO ALT2).bat",
    "general (FAKE TLS AUTO).bat",
    "general (ALT11).bat",
    "general (ALT14).bat",
    "general (ALT).bat",
    "general (SIMPLE FAKE).bat",
    "general (EXP).bat",
    "general.bat",
)


def select_benchmark_strategies(zdir: str, full: bool = False) -> list[str]:
    all_strats = list_strategies(zdir)
    if full:
        return all_strats
    avail = set(all_strats)
    picked = [s for s in QUICK_BENCH_PREFERENCE if s in avail]
    for s in all_strats:
        if len(picked) >= 10:
            break
        if s not in picked:
            picked.append(s)
    return picked


def rank_strategy_results(results: list[StrategyBenchResult]) -> list[StrategyBenchResult]:
    return sorted(
        results,
        key=lambda r: (-r.ok_count, r.avg_ms if r.avg_ms > 0 else 999999, r.bat_name.lower()),
    )


def _probe_url_quick(url: str) -> tuple[bool, float]:
    from . import site_probe

    res = site_probe.probe_url_staged(
        url,
        min_bytes=36864,
        timeout=4.0,
        check_quic=False,
        require_min_bytes=False,
    )
    return res.ok, res.total_ms / 1000.0


def benchmark_strategies(
    zdir: str,
    strategies: list[str],
    cancel_event: threading.Event,
    on_result: Optional[Callable[[int, int, StrategyBenchResult], None]] = None,
) -> tuple[bool, list[StrategyBenchResult], str]:
    if not is_admin():
        return False, [], "Для автоподбора стратегии нужны права администратора."
    if not validate_zapret_dir(zdir):
        return False, [], "Указана некорректная папка Zapret 2.0.0."
    if not strategies:
        return False, [], "Не найдено ни одной стратегии для проверки."

    targets: list[tuple[str, str]] = [
        ("YouTube", "https://www.youtube.com"),
        ("YT-CDN", "https://i.ytimg.com"),
        ("Discord", "https://discord.com"),
        ("DC-GW", "https://gateway.discord.gg"),
        ("CF", "https://www.cloudflare.com"),
    ]
    user_domains = [
        l.strip().lstrip("^")
        for l in read_list_file(zdir, "list-general-user.txt").splitlines()
        if l.strip() and not l.strip().startswith("#") and l.strip() != "domain.example.abc"
    ]
    for dom in user_domains[:2]:
        targets.append((dom, f"https://{dom}"))

    was_running = False
    results: list[StrategyBenchResult] = []
    total = len(strategies)

    with _SERVICE_LOCK:
        was_running = query_service_state("zapret") == "RUNNING"
        if was_running or get_winws_pids():
            pause_service()
            time.sleep(0.4)

        if not _is_system_service_dir(zdir):
            ok_sync, run_zdir, err_sync = sync_zapret_to_system_service_dir(zdir)
            if not ok_sync:
                if was_running:
                    resume_service()
                return False, [], err_sync
        else:
            run_zdir = str(Path(zdir).resolve())

        bin_dir = Path(run_zdir) / "bin"
        bin_exe = bin_dir / "winws2.exe"

        try:
            for idx, bat_name in enumerate(strategies):
                if cancel_event.is_set():
                    break

                try:
                    raw_args = parse_strategy_bat(run_zdir, bat_name)
                    proc = subprocess.Popen(
                        f'"{bin_exe}" {raw_args}',
                        cwd=str(bin_dir),
                        creationflags=CREATE_NO_WINDOW,
                    )
                except Exception as exc:
                    res = StrategyBenchResult(bat_name, 0, len(targets), 0, f"Ошибка запуска: {exc}")
                    results.append(res)
                    if on_result:
                        on_result(idx + 1, total, res)
                    continue

                try:
                    time.sleep(0.9)
                    if proc.poll() is not None:
                        res = StrategyBenchResult(bat_name, 0, len(targets), 0, "winws2.exe завершился сразу")
                    else:
                        ok_times: list[float] = []
                        failed_names: list[str] = []
                        with ThreadPoolExecutor(max_workers=len(targets)) as pool:
                            futs = {pool.submit(_probe_url_quick, u): name for name, u in targets}
                            for fut in as_completed(futs):
                                t_name = futs[fut]
                                ok_p, sec = fut.result()
                                if ok_p:
                                    ok_times.append(sec)
                                else:
                                    failed_names.append(t_name)
                        avg_ms = int(round((sum(ok_times) / len(ok_times)) * 1000)) if ok_times else 0
                        det = (
                            "Все цели доступны"
                            if not failed_names
                            else f"Не ответили: {', '.join(sorted(failed_names))}"
                        )
                        res = StrategyBenchResult(bat_name, len(ok_times), len(targets), avg_ms, det)
                finally:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1.5)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    time.sleep(0.25)

                results.append(res)
                if on_result:
                    on_result(idx + 1, total, res)
        finally:
            for pname in ("winws.exe", "winws2.exe"):
                _run_cmd(["taskkill.exe", "/IM", pname, "/F"], timeout=6, encoding="oem")
            if was_running:
                resume_service()

    ranked = rank_strategy_results(results)
    if cancel_event.is_set():
        return True, ranked, f"Подбор остановлен пользователем (проверено {len(results)} из {total})."
    best = ranked[0] if ranked else None
    summary = (
        f"Лучшая стратегия: {best.bat_name} ({best.ok_count}/{best.total_count}, {best.avg_ms} мс)."
        if best
        else "Проверка завершена."
    )
    return True, ranked, summary


# ------------------------------------------------------------------ Sanitized Diagnostic Report
def sanitize_report_text(text: str) -> str:
    out = text
    home = str(Path.home())
    if home:
        out = re.sub(re.escape(home), "%USERPROFILE%", out, flags=re.IGNORECASE)
    user_name = os.environ.get("USERNAME", "").strip()
    if user_name and len(user_name) >= 2:
        out = re.sub(rf"([\\/])Users([\\/]){re.escape(user_name)}(?=[\\/]|$)", r"\1Users\2%USERNAME%", out, flags=re.IGNORECASE)
    out = re.sub(r"(secret\s*=\s*(?:dd)?)[0-9a-fA-F]{16,64}", r"\1<hidden>", out, flags=re.IGNORECASE)
    out = re.sub(r'("secret"\s*:\s*")[^"]+(")', r"\1<hidden>\2", out, flags=re.IGNORECASE)
    return out


def build_diagnostic_report(
    zdir: str,
    tg_status: Any = None,
    diag_items: Optional[list[DiagnosticItem]] = None,
    test_results: Optional[list[ConnectivityResult]] = None,
) -> str:
    st = get_status(zdir)
    gf = get_game_filter(zdir)
    yt = get_youtube_ws(zdir)
    ip_mode, ip_lines, _ = get_ipset_info(zdir)

    lines = [
        f"=== ZapretManager v{APP_VERSION} Report ===",
        f"OS: Windows {platform.release()} ({platform.version()}) | Admin: {st.is_admin}",
        f"Zapret: v{st.local_version} | Service: {st.zapret_service_state} | WinDivert: {st.windivert_state}",
        f"Strategy: {st.active_strategy or 'none'} | winws2 PIDs: {st.winws_pids or 'none'}",
        f"Modes: YouTubeWS={yt}, IPSet={ip_mode}({ip_lines}), GameFilter={gf.mode}",
        f"ZapretDir: {zdir}",
    ]
    if tg_status is not None:
        lines.append(
            f"TG WS Proxy: running={tg_status.running}, ver=v{tg_status.local_version}, "
            f"addr={tg_status.host}:{tg_status.port}, port_open={tg_status.port_open}, "
            f"stats={tg_status.stats_line or 'n/a'}"
        )
    if diag_items:
        lines.append("--- Diagnostics ---")
        for it in diag_items:
            lines.append(f"[{it.status.upper()}] {it.title}: {it.detail}")
    if test_results:
        lines.append("--- Connectivity ---")
        for r in test_results:
            lines.append(f"{r.name}: HTTP {r.http_code} ({r.time_sec:.2f}s) - {r.detail}")

    return sanitize_report_text("\n".join(lines))


# ------------------------------------------------------------------ App Self-Auto-Update
def parse_sha256sums(text: str, target_filename: Optional[str] = None) -> dict[str, str] | Optional[str]:
    stripped_lines = [l.strip() for l in (text or "").splitlines() if l.strip() and not l.strip().startswith("#")]
    parsed_map: dict[str, str] = {}
    parsed_lower: dict[str, str] = {}

    for line in stripped_lines:
        m = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(.+)", line)
        if not m:
            m_bsd = re.fullmatch(r"SHA256\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64})", line, re.IGNORECASE)
            if m_bsd:
                raw_name = m_bsd.group(1).strip()
                digest = m_bsd.group(2).lower()
            else:
                continue
        else:
            digest = m.group(1).lower()
            raw_name = m.group(2).strip()
        fname = Path(raw_name.replace("\\", "/")).name
        if fname:
            parsed_map[fname] = digest
            parsed_lower[fname.lower()] = digest

    if target_filename is None:
        return parsed_map

    target_low = Path(target_filename.replace("\\", "/")).name.lower() if target_filename else ""
    if not target_low:
        if parsed_lower:
            return next(iter(parsed_lower.values()))
    elif target_low in parsed_lower:
        return parsed_lower[target_low]

    if len(stripped_lines) == 1 and re.fullmatch(r"[0-9a-fA-F]{64}", stripped_lines[0]):
        return stripped_lines[0].lower()
    return None


def verify_sha256_bytes(payload: bytes, expected_hex: str) -> bool:
    clean = (expected_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", clean):
        return False
    actual = hashlib.sha256(payload).hexdigest().lower()
    return hmac.compare_digest(actual, clean)


def verify_file_sha256(path: Path, expected_hex: str) -> bool:
    clean = (expected_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", clean):
        return False
    p = Path(path)
    if not p.is_file():
        return False
    try:
        actual = _sha256_file(p).lower()
    except OSError:
        return False
    return hmac.compare_digest(actual, clean)


def parse_app_release_payload(data: dict[str, Any], local_version: str = APP_VERSION) -> AppReleaseInfo:
    tag = str(data.get("tag_name") or "").strip()
    remote_ver = tag.lstrip("vV")
    default_rel_url = f"{APP_GITHUB_RELEASE_URL}{tag}" if tag else APP_GITHUB_RELEASE_URL
    cand_rel_url = str(data.get("html_url") or "")
    rel_url = cand_rel_url if is_trusted_release_url(cand_rel_url) else default_rel_url
    notes = str(data.get("body") or "").strip()[:400]

    zip_url = ""
    zip_name = ""
    fallback_zip_url = ""
    fallback_zip_name = ""
    sha_urls: dict[str, str] = {}

    for asset in data.get("assets", []):
        orig_name = str(asset.get("name") or "").strip()
        name = orig_name.lower()
        dl = str(asset.get("browser_download_url") or "").strip()
        if not dl or not is_trusted_download_url(dl, repo_prefix="NixonEs/ZapretManager"):
            continue
        if name.endswith(".zip"):
            if "zapretmanager" in name and not zip_url:
                zip_url = dl
                zip_name = orig_name
            elif not fallback_zip_url:
                fallback_zip_url = dl
                fallback_zip_name = orig_name
        elif name == "sha256sums.txt" or name.endswith(".sha256") or name.endswith(".sha256.txt"):
            sha_urls[name] = dl

    if not zip_url:
        zip_url = fallback_zip_url
        zip_name = fallback_zip_name

    sha256_url = ""
    if zip_name:
        sha256_url = sha_urls.get(f"{zip_name.lower()}.sha256") or sha_urls.get(f"{zip_name.lower()}.sha256.txt", "")
    if not sha256_url:
        sha256_url = sha_urls.get("sha256sums.txt") or next(iter(sha_urls.values()), "")

    if not remote_ver:
        return AppReleaseInfo(
            local_version=local_version,
            remote_version="",
            update_available=False,
            release_url=rel_url,
            zip_url=zip_url,
            sha256_url=sha256_url,
            zip_name=zip_name,
            release_notes=notes,
            error="Не удалось прочитать тег версии ZapretManager на GitHub.",
        )

    return AppReleaseInfo(
        local_version=local_version,
        remote_version=remote_ver,
        update_available=is_newer_version(remote_ver, local_version),
        release_url=rel_url,
        zip_url=zip_url,
        sha256_url=sha256_url,
        zip_name=zip_name,
        release_notes=notes,
    )


def get_latest_app_release() -> AppReleaseInfo:
    try:
        raw = _http_get_bytes(
            APP_GITHUB_API_LATEST,
            timeout=8,
            extra_headers={"Accept": "application/vnd.github+json"},
            require_trusted_host=True,
        )
        data = json.loads(raw.decode("utf-8", errors="ignore"))
        if not isinstance(data, dict):
            raise ValueError("Некорректный ответ GitHub API.")
        return parse_app_release_payload(data, APP_VERSION)
    except Exception as exc:
        return AppReleaseInfo(
            local_version=APP_VERSION,
            remote_version="",
            update_available=False,
            release_url="",
            zip_url="",
            error=f"Ошибка проверки обновлений ZapretManager: {exc}",
        )


def stage_app_update_zip(zip_path: Path, staging_root: Path) -> tuple[bool, Optional[Path], str]:
    try:
        extracted = _extract_zip_checked(zip_path, staging_root)
    except Exception as exc:
        return False, None, f"Ошибка распаковки обновления ZapretManager: {exc}"

    candidates: list[Path] = [extracted]
    candidates.extend(sorted(p for p in extracted.iterdir() if p.is_dir()))
    for cand in candidates:
        if (cand / "ZapretManager.exe").is_file() and (cand / "_internal").is_dir():
            return True, cand, ""

    return False, None, "В архиве обновления не найдены ZapretManager.exe и _internal."


def generate_self_update_script() -> str:
    return SELF_UPDATE_PS1_SCRIPT


def build_self_update_command(
    script_path: Path,
    payload_dir: Path,
    app_dir: Path,
    current_pid: int,
    staging_root: Path,
    log_file: Optional[Path] = None,
) -> list[str]:
    cmd = [
        _system_exe("powershell.exe"),
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script_path),
        "-TargetPid",
        str(int(current_pid)),
        "-PayloadDir",
        str(payload_dir),
        "-AppDir",
        str(app_dir),
        "-StageDir",
        str(staging_root),
    ]
    if log_file is not None:
        cmd.extend(["-LogFile", str(log_file)])
    return cmd


def download_and_launch_app_update(rel: AppReleaseInfo) -> tuple[bool, bool, str]:
    if not getattr(sys, "frozen", False):
        return (
            False,
            False,
            "Программа запущена из исходников Python. Для обновления выполните git pull или скачайте новый ZIP со страницы релиза.",
        )
    if not rel.zip_url:
        return False, False, "В релизе на GitHub не найден ZIP-архив для скачивания."
    if not is_trusted_download_url(rel.zip_url, repo_prefix="NixonEs/ZapretManager"):
        return False, False, "Отклонена ссылка на обновление с недоверенного домена."
    if not rel.sha256_url or not is_trusted_download_url(rel.sha256_url, repo_prefix="NixonEs/ZapretManager"):
        return (
            False,
            False,
            "В релизе на GitHub отсутствует файл контрольной суммы SHA256SUMS.txt. Скачайте обновление вручную со страницы релиза.",
        )

    pid = os.getpid()
    ver_tag = re.sub(r"[^0-9A-Za-z._-]", "_", rel.remote_version or "latest")
    try:
        staging_root = _create_secure_staging_dir(prefix=f"ZapretManager_upd_{ver_tag}_")
    except Exception as exc:
        return False, False, f"Не удалось создать защищённую папку обновления: {exc}"
    zip_path = staging_root / "release.zip"

    try:
        sha_raw = _http_get_bytes(rel.sha256_url, timeout=20, require_trusted_host=True).decode("utf-8", errors="ignore")
        target_name = rel.zip_name or Path(urllib.parse.urlparse(rel.zip_url).path).name
        expected_sha = parse_sha256sums(sha_raw, target_name)
        if not expected_sha:
            shutil.rmtree(staging_root, ignore_errors=True)
            return False, False, f"В SHA256SUMS.txt не найдена контрольная сумма для {target_name}."

        payload = _http_get_bytes(rel.zip_url, timeout=120, require_trusted_host=True)
    except Exception as exc:
        shutil.rmtree(staging_root, ignore_errors=True)
        return False, False, f"Не удалось скачать обновление ZapretManager: {exc}"

    if len(payload) < 1024 or not payload.startswith(b"PK"):
        shutil.rmtree(staging_root, ignore_errors=True)
        return False, False, "Скачанный файл обновления не является корректным ZIP-архивом."
    if not verify_sha256_bytes(payload, expected_sha):
        shutil.rmtree(staging_root, ignore_errors=True)
        return False, False, "Контрольная сумма SHA-256 архива обновления не совпала! Обновление отменено."

    zip_path.write_bytes(payload)
    if not verify_file_sha256(zip_path, expected_sha):
        shutil.rmtree(staging_root, ignore_errors=True)
        return False, False, "Контрольная сумма SHA-256 сохранённого архива обновления не совпала! Обновление отменено."
    ok, payload_dir, err = stage_app_update_zip(zip_path, staging_root)
    if not ok or payload_dir is None:
        shutil.rmtree(staging_root, ignore_errors=True)
        return False, False, err or "Некорректный архив обновления ZapretManager."

    app_dir = get_app_dir()
    script_path = staging_root / "apply_update.ps1"
    script_path.write_text(generate_self_update_script(), encoding="utf-8-sig")

    log_file: Optional[Path] = None
    try:
        if is_admin():
            logs_dir = _ensure_admin_private_dir(SAFE_LOGS_DIR, allow_users_rx=True)
            log_file = logs_dir / "last_update.log"
    except Exception:
        log_file = None

    safe_cwd = os.environ.get("SystemRoot", r"C:\Windows")
    try:
        subprocess.Popen(
            build_self_update_command(
                script_path,
                payload_dir,
                app_dir,
                pid,
                staging_root,
                log_file=log_file,
            ),
            cwd=safe_cwd,
            creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except Exception as exc:
        shutil.rmtree(staging_root, ignore_errors=True)
        return False, False, f"Не удалось запустить скрипт обновления: {exc}"

    return (
        True,
        True,
        f"Обновление ZapretManager v{rel.remote_version} (SHA-256 проверен) скачано. Программа сейчас перезапустится...",
    )
