from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

UPDATE_CHECK_TTL_SEC = 24 * 3600

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]


def get_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


PROJECT_DIR = get_app_dir()
CONFIG_PATH = PROJECT_DIR / "app_config.json"
DEFAULT_ZAPRET_DIR = ""
SAFE_PROGRAM_DATA_DIR = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Zapret2Manager"
SAFE_SYSTEM_ZAPRET_DIR = SAFE_PROGRAM_DATA_DIR / "zapret"
SAFE_STAGING_DIR = SAFE_PROGRAM_DATA_DIR / "staging"
SAFE_RUN_DIR = SAFE_PROGRAM_DATA_DIR / "run"
SAFE_LOGS_DIR = SAFE_PROGRAM_DATA_DIR / "logs"


def _is_valid_zapret_dir(p: Path) -> bool:
    return (
        p.is_dir()
        and (p / "service.bat").is_file()
        and (p / "bin" / "winws2.exe").is_file()
        and (p / "lists").is_dir()
    )


def get_bundled_zapret_dir() -> Optional[Path]:
    candidate = get_app_dir() / "zapret"
    if _is_valid_zapret_dir(candidate):
        return candidate.resolve()
    return None


def is_path_risky_for_service(path_str: str) -> tuple[bool, str]:
    if not path_str or not path_str.strip():
        return False, ""
    reasons: list[str] = []
    if re.search(r"[а-яА-ЯёЁ]", path_str):
        reasons.append("путь содержит кириллицу")
    onedrive = os.environ.get("OneDrive", "").strip()
    if onedrive:
        norm_p = os.path.normcase(os.path.abspath(path_str))
        norm_od = os.path.normcase(os.path.abspath(onedrive))
        if norm_p == norm_od or norm_p.startswith(norm_od + os.sep):
            reasons.append("папка находится внутри OneDrive")
    if reasons:
        return True, " и ".join(reasons)
    return False, ""


def detect_zapret_dir() -> str:
    # 1) Bundled Zapret 2.0.0 inside app directory (portable distribution)
    bundled = get_bundled_zapret_dir()
    if bundled is not None:
        return str(bundled)

    # 2) Safe system copy (e.g. C:\ProgramData\Zapret2Manager\zapret)
    if _is_valid_zapret_dir(SAFE_SYSTEM_ZAPRET_DIR):
        return str(SAFE_SYSTEM_ZAPRET_DIR.resolve())

    # 3) Installed zapret service ImagePath in registry
    if winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\zapret",
            ) as key:
                image_path, _ = winreg.QueryValueEx(key, "ImagePath")
                m = re.search(r'"?([^"]+?)\\bin\\winws2\.exe', str(image_path), re.IGNORECASE)
                if m:
                    candidate = Path(m.group(1))
                    if _is_valid_zapret_dir(candidate):
                        return str(candidate.resolve())
        except OSError:
            pass

    # 4) Search common locations (app dir, parent, Downloads, Desktop, C:\)
    app_dir = get_app_dir()
    bases = [
        app_dir,
        app_dir.parent,
        Path.home() / "Downloads",
        Path.home() / "Desktop",
        Path("C:/"),
    ]
    seen: set[Path] = set()
    for base in bases:
        try:
            base_resolved = base.resolve()
        except OSError:
            continue
        if base_resolved in seen or not base_resolved.is_dir():
            continue
        seen.add(base_resolved)

        if base in (app_dir, app_dir.parent) and _is_valid_zapret_dir(base_resolved):
            return str(base_resolved)

        try:
            subdirs = sorted(
                (d for d in base_resolved.iterdir() if d.is_dir() and "zapret" in d.name.lower()),
                key=lambda p: p.name.lower(),
            )
        except OSError:
            continue

        for sub in subdirs:
            if _is_valid_zapret_dir(sub):
                return str(sub.resolve())
            try:
                nested = sorted(
                    (d for d in sub.iterdir() if d.is_dir() and "zapret" in d.name.lower()),
                    key=lambda p: p.name.lower(),
                )
            except OSError:
                continue
            for n in nested:
                if _is_valid_zapret_dir(n):
                    return str(n.resolve())

    return ""


def get_bundled_tg_proxy_exe() -> Optional[Path]:
    candidate = get_app_dir() / "tg-proxy" / "TgWsProxy_windows.exe"
    if candidate.is_file():
        return candidate.resolve()
    return None


def _is_in_user_temp_or_downloads(path: Path) -> bool:
    try:
        resolved = os.path.normcase(os.path.abspath(str(path.resolve())))
    except OSError:
        return True
    roots: list[Path] = [Path.home() / "Downloads", Path(tempfile.gettempdir())]
    for env_key in ("TEMP", "TMP"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.append(Path(val))
    for root in roots:
        try:
            r_norm = os.path.normcase(os.path.abspath(str(root.resolve())))
        except OSError:
            continue
        if resolved == r_norm or resolved.startswith(r_norm + os.sep):
            return True
    return False


def detect_tg_proxy_exe() -> str:
    # 1) Bundled tg-proxy\TgWsProxy_windows.exe inside portable app dir
    bundled = get_bundled_tg_proxy_exe()
    if bundled is not None:
        return str(bundled)

    # 2) Dev vendor copy
    dev_cand = get_app_dir() / "vendor" / "tg-proxy" / "TgWsProxy_windows.exe"
    if dev_cand.is_file():
        return str(dev_cand.resolve())

    # 3) Autostart registry entry HKCU\...\Run\TgWsProxy (exact exe name, never from Downloads/TEMP)
    if winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "TgWsProxy")
                raw = str(val).strip().strip('"')
                if raw:
                    cand = Path(raw.split('" ')[0].strip('"'))
                    if (
                        cand.is_file()
                        and cand.name.lower() in ("tgwsproxy_windows.exe", "tgwsproxy.exe")
                        and not _is_in_user_temp_or_downloads(cand)
                    ):
                        return str(cand.resolve())
        except OSError:
            pass

    return ""


@dataclass
class AppConfig:
    zapret_dir: str = DEFAULT_ZAPRET_DIR
    minimize_to_tray: bool = False
    start_minimized: bool = False
    auto_check_updates: bool = True
    tg_proxy_exe: str = ""
    window_width: int = 1180
    window_height: int = 780
    window_x: Optional[int] = None
    window_y: Optional[int] = None
    last_tab: int = 0
    live_metrics_enabled: bool = True
    theme: str = "dark"
    language: str = "ru"
    watchdog_enabled: bool = False
    network_profiles_enabled: bool = False
    network_strategies: dict[str, str] = field(default_factory=dict)
    lan_proxy_enabled: bool = False
    lan_proxy_port: int = 8888
    lan_proxy_mode: str = "zapret_lists"
    last_app_update_check: float = 0.0
    last_zapret_update_check: float = 0.0
    last_tg_update_check: float = 0.0


def should_run_update_check(
    last_ts: float,
    now: Optional[float] = None,
    ttl: float = UPDATE_CHECK_TTL_SEC,
) -> bool:
    try:
        ts = float(last_ts)
    except (TypeError, ValueError):
        return True
    if not math.isfinite(ts) or ts <= 0.0:
        return True
    current = time.time() if now is None else float(now)
    if not math.isfinite(current):
        return True
    return (current - ts) >= float(ttl)


def _sanitize_network_strategies(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    cleaned: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        net_key = k.strip()
        bat_name = v.strip()
        if not net_key or len(net_key) > 128:
            continue
        if (
            not bat_name
            or not bat_name.lower().endswith(".bat")
            or "/" in bat_name
            or "\\" in bat_name
            or ".." in bat_name
            or ":" in bat_name
            or "\x00" in bat_name
        ):
            continue
        cleaned[net_key] = bat_name
    return cleaned


def _clamp_int(val: Any, default: int, min_val: int, max_val: int) -> int:
    try:
        num = int(val)
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, num))


def _optional_int(val: Any) -> Optional[int]:
    if val is None:
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _safe_nonneg_float(val: Any, default: float = 0.0) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        num = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num) or num < 0.0:
        return default
    return num


def atomic_write_text(path: Path, text: str, encoding: str = "utf-8") -> None:
    """Write text to path atomically via a sibling temporary file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding=encoding) as fp:
            fp.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_config(path: Path = CONFIG_PATH) -> AppConfig:
    if not path.exists():
        cfg = AppConfig(
            zapret_dir=detect_zapret_dir(),
            tg_proxy_exe=detect_tg_proxy_exe(),
        )
        try:
            save_config(cfg, path)
        except OSError:
            pass
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("app_config.json root must be a JSON object")
        zdir = str(raw.get("zapret_dir") or "")
        tg_exe = str(raw.get("tg_proxy_exe") or "")
        cfg = AppConfig(
            zapret_dir=zdir,
            minimize_to_tray=bool(raw.get("minimize_to_tray", False)),
            start_minimized=bool(raw.get("start_minimized", False)),
            auto_check_updates=bool(raw.get("auto_check_updates", True)),
            tg_proxy_exe=tg_exe,
            window_width=_clamp_int(raw.get("window_width"), 1180, 960, 3840),
            window_height=_clamp_int(raw.get("window_height"), 780, 640, 2160),
            window_x=_optional_int(raw.get("window_x")),
            window_y=_optional_int(raw.get("window_y")),
            last_tab=_clamp_int(raw.get("last_tab"), 0, 0, 6),
            live_metrics_enabled=bool(raw.get("live_metrics_enabled", True)),
            theme=str(raw.get("theme")) if raw.get("theme") in ("dark", "oled", "indigo", "plum") else "dark",
            language=str(raw.get("language")) if raw.get("language") in ("ru", "en", "tt") else "ru",
            watchdog_enabled=bool(raw.get("watchdog_enabled", False)),
            network_profiles_enabled=bool(raw.get("network_profiles_enabled", False)),
            network_strategies=_sanitize_network_strategies(raw.get("network_strategies")),
            lan_proxy_enabled=bool(raw.get("lan_proxy_enabled", False)),
            lan_proxy_port=_clamp_int(raw.get("lan_proxy_port"), 8888, 1024, 65535),
            lan_proxy_mode=(
                str(raw.get("lan_proxy_mode"))
                if raw.get("lan_proxy_mode") in ("zapret_lists", "all")
                else "zapret_lists"
            ),
            last_app_update_check=_safe_nonneg_float(raw.get("last_app_update_check")),
            last_zapret_update_check=_safe_nonneg_float(raw.get("last_zapret_update_check")),
            last_tg_update_check=_safe_nonneg_float(raw.get("last_tg_update_check")),
        )
        changed = False
        if not cfg.zapret_dir or not _is_valid_zapret_dir(Path(cfg.zapret_dir)):
            detected = detect_zapret_dir()
            if detected:
                cfg.zapret_dir = detected
                changed = True
        if not cfg.tg_proxy_exe or not Path(cfg.tg_proxy_exe).is_file():
            detected_tg = detect_tg_proxy_exe()
            if detected_tg:
                cfg.tg_proxy_exe = detected_tg
                changed = True
        if changed:
            try:
                save_config(cfg, path)
            except OSError:
                pass
        return cfg
    except Exception:
        return AppConfig(
            zapret_dir=detect_zapret_dir(),
            tg_proxy_exe=detect_tg_proxy_exe(),
        )


def save_config(cfg: AppConfig, path: Path = CONFIG_PATH) -> None:
    atomic_write_text(
        path,
        json.dumps(asdict(cfg), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
