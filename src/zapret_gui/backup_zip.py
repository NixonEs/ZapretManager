from __future__ import annotations

import datetime
import json
import os
import re
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import APP_VERSION

MANIFEST_NAME = "manifest.json"
APP_CONFIG_ARCNAME = "app_config.json"
VPN_PROFILES_ARCNAME = "vpn/profiles.json"
USER_LIST_FILES: tuple[str, ...] = (
    "list-general-user.txt",
    "list-exclude-user.txt",
    "ipset-exclude-user.txt",
)

MAX_BACKUP_UNCOMPRESSED_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_BACKUP_MEMBERS = 50

_SENSITIVE_KEY_RE = re.compile(
    r"secret|token|password|key|auth|cookie|sub_url|subscription",
    re.IGNORECASE,
)
_DRIVE_PREFIX_RE = re.compile(r"^[a-zA-Z]:")
_WIN_USERS_RE = re.compile(r"([a-zA-Z]:[\\/]+Users[\\/]+)[^\\/\s\"']+", re.IGNORECASE)


def _scrub_user_profile_path(text: str) -> str:
    if not text:
        return text
    result = text
    candidates: list[str] = []
    env_profile = os.environ.get("USERPROFILE", "").strip()
    if env_profile:
        candidates.append(env_profile)
    try:
        home = str(Path.home()).strip()
        if home and home not in candidates:
            candidates.append(home)
    except OSError:
        pass
    for base in candidates:
        base_bs = base.replace("/", "\\").rstrip("\\")
        base_fs = base.replace("\\", "/").rstrip("/")
        if base_bs:
            result = re.sub(re.escape(base_bs), "%USERPROFILE%", result, flags=re.IGNORECASE)
        if base_fs and base_fs != base_bs:
            result = re.sub(re.escape(base_fs), "%USERPROFILE%", result, flags=re.IGNORECASE)
    result = _WIN_USERS_RE.sub("%USERPROFILE%", result)
    return result


def _sanitize_value(val: Any, scrub_user_paths: bool) -> Any:
    if isinstance(val, dict):
        return sanitize_app_config_dict(val, scrub_user_paths=scrub_user_paths)
    if isinstance(val, list):
        return [_sanitize_value(item, scrub_user_paths=scrub_user_paths) for item in val]
    if isinstance(val, str) and scrub_user_paths:
        return _scrub_user_profile_path(val)
    return val


def sanitize_app_config_dict(
    raw: dict[str, Any],
    scrub_user_paths: bool = True,
) -> dict[str, Any]:
    """Return a copy of app_config dict with sensitive keys removed and personal paths scrubbed."""
    cleaned: dict[str, Any] = {}
    for key, val in raw.items():
        if not isinstance(key, str):
            continue
        if _SENSITIVE_KEY_RE.search(key):
            continue
        if key == "tg_proxy_exe":
            cleaned[key] = ""
            continue
        cleaned[key] = _sanitize_value(val, scrub_user_paths=scrub_user_paths)
    return cleaned


def _is_safe_arcname(name: str) -> bool:
    """Reject empty names, null bytes, absolute paths, drive letters, and '..' traversal."""
    if not name or "\x00" in name:
        return False
    if name.startswith(("/", "\\")):
        return False
    if _DRIVE_PREFIX_RE.match(name):
        return False
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    for part in parts:
        if part == "..":
            return False
    return True


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.stem}_",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, remaining: int) -> bytes:
    with zf.open(info, "r") as fp:
        data = fp.read(remaining + 1)
    if len(data) > remaining:
        raise ValueError("Размер распакованных данных превышает лимит 10 МБ.")
    return data


def export_backup_zip(
    dest_zip: Path,
    app_config_path: Optional[Path] = None,
    zapret_dir: str = "",
    vpn_profiles_path: Optional[Path] = None,
    strip_secrets: bool = True,
) -> tuple[bool, str]:
    """Create a safe configuration backup zip atomically."""
    dest = Path(dest_zip)
    files_added: list[str] = []
    vpn_included = False
    tmp_path: Optional[str] = None

    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{dest.stem}_",
            suffix=".tmp",
            dir=str(dest.parent),
        )
        os.close(fd)

        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            # 1) app_config.json
            if app_config_path is not None:
                cfg_p = Path(app_config_path)
                if cfg_p.is_file():
                    raw_text = cfg_p.read_text(encoding="utf-8")
                    raw_obj = json.loads(raw_text)
                    if isinstance(raw_obj, dict):
                        out_obj = sanitize_app_config_dict(raw_obj) if strip_secrets else raw_obj
                        payload = json.dumps(out_obj, ensure_ascii=False, indent=2)
                    else:
                        payload = raw_text
                    zf.writestr(APP_CONFIG_ARCNAME, payload.encode("utf-8"))
                    files_added.append(APP_CONFIG_ARCNAME)

            # 2) Zapret user lists
            zdir_str = str(zapret_dir).strip() if zapret_dir else ""
            if zdir_str:
                lists_dir = Path(zdir_str) / "lists"
                for fname in USER_LIST_FILES:
                    fpath = lists_dir / fname
                    if fpath.is_file():
                        arcname = f"lists/{fname}"
                        zf.writestr(arcname, fpath.read_bytes())
                        files_added.append(arcname)

            # 3) VPN profiles ONLY when strip_secrets=False
            if not strip_secrets and vpn_profiles_path is not None:
                vp = Path(vpn_profiles_path)
                if vp.is_file():
                    zf.writestr(VPN_PROFILES_ARCNAME, vp.read_bytes())
                    files_added.append(VPN_PROFILES_ARCNAME)
                    vpn_included = True

            # 4) manifest.json
            manifest = {
                "app": "ZapretManager",
                "version": APP_VERSION,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "strip_secrets": bool(strip_secrets),
                "vpn_included": vpn_included,
                "files": files_added,
            }
            zf.writestr(
                MANIFEST_NAME,
                json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"),
            )

        os.replace(tmp_path, dest)
        tmp_path = None
    except Exception as exc:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False, f"Ошибка создания бэкапа: {exc}"

    mode_note = "без секретов и VPN-ключей" if strip_secrets else "полный (с VPN-профилями)"
    return True, (
        f"Бэкап сохранён ({mode_note}): {dest.name}. "
        f"Файлов: {len(files_added)}."
    )


def import_backup_zip(
    src_zip: Path,
    app_config_path: Optional[Path] = None,
    zapret_dir: str = "",
    vpn_profiles_path: Optional[Path] = None,
) -> tuple[bool, str]:
    """Validate and restore allowlisted configuration files from a backup zip."""
    src = Path(src_zip)
    if not src.is_file():
        return False, f"Файл бэкапа не найден: {src}"

    allowed_list_arcnames = {f"lists/{fname}": fname for fname in USER_LIST_FILES}
    restored: list[str] = []

    try:
        with zipfile.ZipFile(src, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_BACKUP_MEMBERS:
                return (
                    False,
                    f"Архив отклонён: слишком много файлов ({len(infos)} > {MAX_BACKUP_MEMBERS}).",
                )

            total_declared = 0
            by_norm: dict[str, zipfile.ZipInfo] = {}
            for info in infos:
                if not _is_safe_arcname(info.filename):
                    return (
                        False,
                        f"Архив отклонён: небезопасный путь в архиве ({info.filename!r}).",
                    )
                if info.file_size < 0:
                    return False, f"Архив отклонён: некорректный размер файла ({info.filename!r})."
                total_declared += info.file_size
                if total_declared > MAX_BACKUP_UNCOMPRESSED_BYTES:
                    return (
                        False,
                        "Архив отклонён: общий размер распакованных данных превышает 10 МБ.",
                    )
                if not info.is_dir():
                    norm = info.filename.replace("\\", "/")
                    by_norm[norm] = info

            if MANIFEST_NAME not in by_norm:
                return False, "Архив отклонён: отсутствует manifest.json."

            remaining = MAX_BACKUP_UNCOMPRESSED_BYTES
            manifest_bytes = _read_member_bounded(zf, by_norm[MANIFEST_NAME], remaining)
            remaining -= len(manifest_bytes)
            try:
                manifest = json.loads(manifest_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return False, f"Архив отклонён: повреждённый manifest.json ({exc})."
            if not isinstance(manifest, dict):
                return False, "Архив отклонён: некорректный формат manifest.json."

            # Restore app_config.json
            if APP_CONFIG_ARCNAME in by_norm and app_config_path is not None:
                data = _read_member_bounded(zf, by_norm[APP_CONFIG_ARCNAME], remaining)
                remaining -= len(data)
                try:
                    parsed = json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    return False, f"Не удалось прочитать app_config.json из архива: {exc}"
                if not isinstance(parsed, dict):
                    return False, "Некорректный формат app_config.json в архиве."
                _atomic_write_bytes(Path(app_config_path), data)
                restored.append("app_config.json")

            # Restore user lists
            zdir_str = str(zapret_dir).strip() if zapret_dir else ""
            if zdir_str:
                lists_dir = Path(zdir_str) / "lists"
                for arcname, fname in allowed_list_arcnames.items():
                    if arcname in by_norm:
                        data = _read_member_bounded(zf, by_norm[arcname], remaining)
                        remaining -= len(data)
                        _atomic_write_bytes(lists_dir / fname, data)
                        restored.append(f"lists/{fname}")

            # Restore VPN profiles if present in archive and destination provided
            if VPN_PROFILES_ARCNAME in by_norm and vpn_profiles_path is not None:
                data = _read_member_bounded(zf, by_norm[VPN_PROFILES_ARCNAME], remaining)
                remaining -= len(data)
                try:
                    json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    return False, f"Не удалось прочитать vpn/profiles.json из архива: {exc}"
                _atomic_write_bytes(Path(vpn_profiles_path), data)
                restored.append("vpn/profiles.json")

    except zipfile.BadZipFile:
        return False, "Архив повреждён или не является корректным ZIP-файлом."
    except ValueError as exc:
        return False, f"Архив отклонён: {exc}"
    except Exception as exc:
        return False, f"Ошибка импорта бэкапа: {exc}"

    if not restored:
        return True, "Архив проверен, но файлов для восстановления не найдено."
    return True, f"Восстановлено из бэкапа ({len(restored)}): {', '.join(restored)}."
