import io
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional
from uuid import uuid4

import psutil
from PySide6.QtCore import QProcess, QSignalBlocker, QSize, Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import backend as bk
from . import dpapi
from . import vpn_killswitch
from . import vpn_latency
from . import vpn_subs
from . import warp_client
from .config import atomic_write_text, get_app_dir
from .exception_list import ExceptionList
from .interface_text import tr
from .network_diagnostics import record
from .process_picker import ProcessPicker
from .theme import create_nav_icon
from .vpn_config import (
    ADGUARD_SERVERS,
    DEFAULT_DIRECT_SITES,
    amneziawg,
    awg_adguard,
    check_openvpn,
    config,
    domain_suffixes,
    parse_multi_import,
    subscription,
    wireguard,
)

_LOCAL_APPDATA = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
DATA = _LOCAL_APPDATA / "ZapretManager" / "vpn"
STORE = DATA / "profiles.json"
LEGACY_DATA = _LOCAL_APPDATA / "SuperManager" / "vpn"
PROGRAMS = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
SING_BOX_GITHUB_API_LATEST = "https://api.github.com/repos/Leadaxe/sing-box-lx/releases/latest"
SING_BOX_REPO_PREFIX = "Leadaxe/sing-box-lx"


def _is_safe_public_https_url(url: str) -> bool:
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception:
        return False
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = parsed.hostname.strip().rstrip(".").lower()
    if not host or host == "localhost" or host.endswith(".local"):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


class _SafeSubRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_safe_public_https_url(target):
            raise urllib.error.URLError(f"Отклонён небезопасный редирект подписки: {target}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _migrate_legacy_vpn_data() -> None:
    if STORE.exists():
        return
    legacy_store = LEGACY_DATA / "profiles.json"
    if not legacy_store.is_file():
        return
    try:
        DATA.mkdir(parents=True, exist_ok=True)
        try:
            dpapi.restrict_path_acl(DATA)
        except Exception:
            pass
        for item in LEGACY_DATA.iterdir():
            if item.is_file() and item.suffix.lower() in (".ovpn", ".conf"):
                dst = DATA / item.name
                if not dst.exists():
                    shutil.copy2(item, dst)
        raw = legacy_store.read_text("utf-8")
        try:
            parsed = json.loads(raw)
        except ValueError:
            shutil.copy2(legacy_store, STORE)
            return
        if isinstance(parsed, dict):
            legacy_prefix = str(LEGACY_DATA)
            for prof in parsed.get("profiles", []):
                if isinstance(prof, dict):
                    p_str = str(prof.get("path") or "")
                    if p_str and p_str.lower().startswith(legacy_prefix.lower()):
                        rel = Path(p_str).name
                        prof["path"] = str(DATA / rel)
            protected = dpapi.protect_json_secrets(parsed)
            atomic_write_text(STORE, json.dumps(protected, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def resolve_sing_box_exe() -> Optional[Path]:
    app_dir = get_app_dir()
    for cand in (
        app_dir / "vpn" / "sing-box.exe",
        DATA / "bin" / "sing-box.exe",
        app_dir / "vendor" / "vpn" / "sing-box.exe",
    ):
        if cand.is_file():
            return cand.resolve()
    return None


def resolve_amneziawg_exe() -> Optional[Path]:
    cand = PROGRAMS / "AmneziaWG" / "amneziawg.exe"
    if cand.is_file():
        return cand.resolve()
    return None


def get_sing_box_flavor(exe_path: Optional[Path] = None) -> str:
    sb = exe_path or resolve_sing_box_exe()
    if sb is None:
        return ""
    meta_file = sb.parent / "sing-box-meta.json"
    if meta_file.is_file():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(meta, dict):
                flav = str(meta.get("flavor") or "").strip()
                if flav:
                    return flav
        except (OSError, ValueError):
            pass
    return "sing-box"


def sing_box_supports_awg() -> bool:
    sb = resolve_sing_box_exe()
    return sb is not None and get_sing_box_flavor(sb) == "sing-box-lx"


def delete_downloaded_sing_box() -> tuple[bool, str]:
    bin_dir = DATA / "bin"
    target = bin_dir / "sing-box.exe"
    if not target.is_file():
        return False, "Скачанное ядро VPN не найдено."
    for fn in ("sing-box.exe", "libcronet.dll", "sing-box-version.txt", "sing-box-meta.json"):
        p = bin_dir / fn
        if p.is_file():
            try:
                p.unlink()
            except OSError as exc:
                return False, f"Не удалось удалить {fn}: {exc}"
    return True, "Скачанное ядро sing-box-lx удалено."


def _write_bytes_atomic(target: Path, payload: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.stem}_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(payload)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def download_sing_box_from_github() -> tuple[bool, str]:
    try:
        raw = bk._http_get_bytes(
            SING_BOX_GITHUB_API_LATEST,
            timeout=15,
            extra_headers={"Accept": "application/vnd.github+json"},
            require_trusted_host=True,
        )
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception as exc:
        return False, f"Не удалось получить список релизов sing-box-lx: {exc}"

    tag = str(data.get("tag_name") or "").strip() if isinstance(data, dict) else ""
    assets = data.get("assets", []) if isinstance(data, dict) else []
    selected_asset = None
    fallback_asset = None
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").lower()
        dl = str(asset.get("browser_download_url") or "")
        if not (name.startswith("sing-box") and name.endswith("-windows-amd64.zip")):
            continue
        if not bk.is_trusted_download_url(dl, repo_prefix=SING_BOX_REPO_PREFIX):
            continue
        if "legacy" in name:
            if fallback_asset is None:
                fallback_asset = asset
        else:
            selected_asset = asset
            break

    chosen = selected_asset or fallback_asset
    if not chosen:
        return False, f"В последнем релизе {SING_BOX_REPO_PREFIX} не найден архив windows-amd64.zip."

    dl_url = str(chosen.get("browser_download_url") or "")
    expected_sha256 = ""
    dig = str(chosen.get("digest") or "").strip()
    m_dig = re.fullmatch(r"sha256:([0-9a-fA-F]{64})", dig, re.IGNORECASE)
    if m_dig:
        expected_sha256 = m_dig.group(1).lower()

    try:
        payload = bk._http_get_bytes(dl_url, timeout=90, require_trusted_host=True)
    except Exception as exc:
        return False, f"Ошибка скачивания sing-box-lx: {exc}"

    if len(payload) < 1024 or not payload.startswith(b"PK"):
        return False, "Скачанный файл sing-box-lx не является корректным ZIP-архивом."
    if expected_sha256 and not bk.verify_sha256_bytes(payload, expected_sha256):
        return False, "Контрольная сумма SHA-256 архива sing-box-lx не совпала."

    exe_bytes: Optional[bytes] = None
    cronet_bytes: Optional[bytes] = None
    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                return False, f"Архив sing-box-lx повреждён (файл {bad})."
            for member in zf.infolist():
                norm = member.filename.replace("\\", "/")
                if norm.startswith("/") or ".." in Path(member.filename).parts:
                    return False, f"Небезопасный путь в архиве sing-box-lx: {member.filename}"
                low_norm = norm.lower()
                if low_norm == "sing-box.exe" or low_norm.endswith("/sing-box.exe"):
                    exe_bytes = zf.read(member)
                elif low_norm == "libcronet.dll" or low_norm.endswith("/libcronet.dll"):
                    cronet_bytes = zf.read(member)
    except Exception as exc:
        return False, f"Ошибка распаковки архива sing-box-lx: {exc}"

    if not exe_bytes or len(exe_bytes) < 1024 * 1024 or not exe_bytes.startswith(b"MZ"):
        return False, "В архиве не найден корректный бинарник sing-box.exe."

    bin_dir = DATA / "bin"
    target = bin_dir / "sing-box.exe"
    try:
        _write_bytes_atomic(target, exe_bytes)
        if cronet_bytes and cronet_bytes.startswith(b"MZ"):
            _write_bytes_atomic(bin_dir / "libcronet.dll", cronet_bytes)
    except Exception as exc:
        return False, f"Не удалось сохранить sing-box.exe: {exc}"

    ver_clean = tag.lstrip("vV") or "latest"
    try:
        atomic_write_text(bin_dir / "sing-box-version.txt", ver_clean + "\n", encoding="utf-8")
        atomic_write_text(
            bin_dir / "sing-box-meta.json",
            json.dumps({"flavor": "sing-box-lx", "version": ver_clean}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except OSError:
        pass
    return True, f"Ядро sing-box-lx ({ver_clean}) установлено в {target}."


def download_with_meta(url) -> tuple[list[dict], int, dict[str, Any]]:
    if not _is_safe_public_https_url(url):
        raise ValueError("Для подписки нужен публичный HTTPS-адрес")
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ZapretManager/3.0.0 (Windows; sing-box)",
            "Accept": "text/plain, application/octet-stream;q=0.9, */*;q=0.1",
        },
    )
    openers = (
        urllib.request.build_opener(_SafeSubRedirectHandler()),
        urllib.request.build_opener(urllib.request.ProxyHandler({}), _SafeSubRedirectHandler()),
    )
    data = None
    resp_headers: dict[str, str] = {}
    last_exc = None
    for opener in openers:
        try:
            with opener.open(request, timeout=20) as response:
                data = response.read(4_000_001)
                headers_obj = getattr(response, "headers", None)
                if headers_obj is not None:
                    for key in ("Subscription-Userinfo", "Profile-Title"):
                        val = headers_obj.get(key)
                        if val:
                            resp_headers[key.lower()] = str(val).strip()
            break
        except urllib.error.HTTPError as exc:
            raise ValueError(
                f"Сервер подписки вернул HTTP {exc.code}. Проверьте доступ и поддержку универсальной ссылки."
            ) from None
        except urllib.error.URLError as exc:
            if "небезопасный редирект" in str(exc.reason):
                raise ValueError(str(exc.reason)) from None
            last_exc = exc
        except OSError as exc:
            last_exc = exc
    if data is None:
        raise ValueError(f"Сервер подписки недоступен ({last_exc})") from None
    if len(data) > 4_000_000:
        raise ValueError("Подписка превышает 4 МБ")
    profiles, skipped = parse_multi_import(data.decode("utf-8-sig"))
    userinfo = vpn_subs.parse_subscription_userinfo(resp_headers.get("subscription-userinfo", ""))
    title = vpn_subs.decode_profile_title(resp_headers.get("profile-title", ""))
    import time as _time
    meta: dict[str, Any] = vpn_subs.SubscriptionInfo(
        url=str(url),
        upload_bytes=int(userinfo.get("upload", 0)),
        download_bytes=int(userinfo.get("download", 0)),
        total_bytes=int(userinfo.get("total", 0)),
        expire_ts=userinfo.get("expire"),
        updated_at=_time.time(),
        title=title,
    ).to_dict()
    return profiles, skipped, meta


def download(url):
    profiles, skipped, _meta = download_with_meta(url)
    return profiles, skipped


def _resolve_profile_server_ips(profile: dict) -> list[str]:
    """Extract and resolve server IPv4/IPv6 addresses from a VPN profile for Kill Switch."""
    hosts: list[str] = []
    node = profile.get("node") if isinstance(profile, dict) else None
    if isinstance(node, dict):
        if node.get("server"):
            hosts.append(str(node["server"]).strip())
        for peer in node.get("peers") or []:
            if isinstance(peer, dict) and peer.get("address"):
                hosts.append(str(peer["address"]).strip())

    ips: list[str] = []
    seen: set[str] = set()
    for host in hosts:
        if not host:
            continue
        try:
            ip_obj = ipaddress.ip_address(host)
            ip_str = str(ip_obj)
            if ip_str not in seen:
                seen.add(ip_str)
                ips.append(ip_str)
            continue
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos:
                addr = str(info[4][0]).strip()
                ip_obj = ipaddress.ip_address(addr)
                ip_str = str(ip_obj)
                if ip_str not in seen:
                    seen.add(ip_str)
                    ips.append(ip_str)
        except (OSError, ValueError):
            continue
    return ips


def find_unreachable_sites(domains):
    curl = bk._system_exe("curl.exe")

    def unavailable(domain):
        try:
            result = subprocess.run(
                [
                    str(curl),
                    "-sS",
                    "-I",
                    "--noproxy",
                    "*",
                    "--connect-timeout",
                    "3",
                    "--max-time",
                    "5",
                    "-o",
                    "NUL",
                    "-w",
                    "%{http_code}",
                    "https://" + domain,
                ],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            return result.returncode != 0 or result.stdout.strip() == "451"
        except subprocess.TimeoutExpired:
            return True

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            return [domain for domain, failed in zip(domains, pool.map(unavailable, domains)) if failed]
    except OSError as exc:
        return str(exc)


class VpnPage(QWidget):
    def __init__(self, owner, home):
        super().__init__()
        self.owner = owner
        self.home = home
        self.routing_probe = False
        self.connecting = False
        self.credential_file = None
        self._killswitch_enabled = False
        self._latency_map: dict[str, Optional[int]] = {}
        self._running_profile_index: int = -1
        self._switch_target_profile: Optional[dict] = None
        self._delete_buttons: list[QPushButton] = []
        self._import_buttons: list[QPushButton] = []
        self.proc = QProcess(self)
        self.proc.finished.connect(self.finished)
        self.proc.errorOccurred.connect(self._on_proc_error)
        DATA.mkdir(parents=True, exist_ok=True)
        try:
            dpapi.restrict_path_acl(DATA)
        except Exception:
            pass
        _migrate_legacy_vpn_data()

        loaded_data = {}
        if STORE.is_file():
            try:
                raw_json = json.loads(STORE.read_text("utf-8"))
                if isinstance(raw_json, dict):
                    loaded_data = dpapi.unprotect_json_secrets(raw_json)
            except (OSError, ValueError):
                loaded_data = {}
        self.data = loaded_data

        raw_sub_meta = self.data.get("sub_meta")
        self._sub_meta: dict[str, dict[str, Any]] = (
            dict(raw_sub_meta) if isinstance(raw_sub_meta, dict) else {}
        )
        self.data["sub_meta"] = self._sub_meta
        self._auto_refresh_in_flight: set[str] = set()
        self._mixed_proxy_endpoint: str = ""
        raw_recent = self.data.get("recent_profiles")
        self._recent_profile_ids: list[str] = (
            [str(x) for x in raw_recent if isinstance(x, str) and x][:10]
            if isinstance(raw_recent, list)
            else []
        )
        raw_profiles = self.data.get("profiles")
        self.profiles = raw_profiles if isinstance(raw_profiles, list) else []
        self.data["profiles"] = self.profiles
        for profile in self.profiles:
            if isinstance(profile, dict) and profile.get("kind") == "wireguard" and "imported_mtu" not in profile:
                node = profile["node"]
                profile["imported_mtu"] = node.get("mtu", 1280)
                node["mtu"] = 1280
        self.awg = str(self.data.get("active_awg") or "")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)
        layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        title = QLabel("VPN")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        core_row = QHBoxLayout()
        core_row.setSpacing(8)
        self.lbl_singbox = QLabel()
        self.lbl_singbox.setWordWrap(True)
        self.btn_dl_singbox = QPushButton(tr("Скачать ядро с GitHub"))
        self.btn_dl_singbox.setObjectName("AccentBtn")
        self.btn_dl_singbox.clicked.connect(self._on_download_singbox)
        self.btn_del_singbox = QPushButton()
        self.btn_del_singbox.setObjectName("DangerBtn")
        self.btn_del_singbox.setIcon(create_nav_icon("trash", "#F87171", 16))
        self.btn_del_singbox.setIconSize(QSize(16, 16))
        self.btn_del_singbox.setFixedWidth(40)
        self.btn_del_singbox.setToolTip(tr("Удалить ядро"))
        self.btn_del_singbox.clicked.connect(self._on_delete_singbox)
        core_row.addWidget(self.lbl_singbox, 1)
        core_row.addWidget(self.btn_dl_singbox)
        core_row.addWidget(self.btn_del_singbox)
        layout.addLayout(core_row)

        self.active_profile = QLabel()
        self.active_profile.setWordWrap(True)
        active_row = QHBoxLayout()
        active_row.setSpacing(8)
        active_row.addWidget(self.active_profile, 1)
        self.btn_switch_node = QPushButton("Переключить узел")
        self.btn_switch_node.setObjectName("AccentBtn")
        self.btn_switch_node.setMinimumHeight(34)
        self.btn_switch_node.clicked.connect(lambda: self.guard(self.switch_node))
        self.btn_switch_node.hide()
        active_row.addWidget(self.btn_switch_node)
        self.btn_check_latency = QPushButton("Проверить задержки")
        self.btn_check_latency.setMinimumHeight(34)
        self.btn_check_latency.clicked.connect(self._on_check_latency)
        active_row.addWidget(self.btn_check_latency)
        self.btn_pick_fastest = QPushButton("⚡ Самый быстрый")
        self.btn_pick_fastest.setMinimumHeight(34)
        self.btn_pick_fastest.setToolTip("Выбрать доступный узел с минимальной задержкой (ms).")
        self.btn_pick_fastest.clicked.connect(self._on_pick_fastest)
        active_row.addWidget(self.btn_pick_fastest)
        self.btn_add_warp = QPushButton("+ Бесплатный WARP")
        self.btn_add_warp.setObjectName("SuccessBtn")
        self.btn_add_warp.setMinimumHeight(34)
        self.btn_add_warp.clicked.connect(self._on_register_warp)
        active_row.addWidget(self.btn_add_warp)
        layout.addLayout(active_row)
        self.lbl_sub_info = QLabel()
        self.lbl_sub_info.setWordWrap(True)
        self.lbl_sub_info.setStyleSheet("color: #93C5FD; font-size: 12px;")
        self.lbl_sub_info.hide()
        layout.addWidget(self.lbl_sub_info)
        self.list = QComboBox(self)
        self.list.hide()
        self.list.addItems([p["name"] for p in self.profiles])
        if self.profiles:
            idx_val = int(self.data.get("index", 0) or 0)
            self.list.setCurrentIndex(max(0, min(idx_val, len(self.profiles) - 1)))

        self.profile_tabs = QTabWidget()
        layout.addWidget(self.profile_tabs)
        self.file_profiles, file_group = self.profile_tab("Из файлов")
        self.sub_profiles, sub_group = self.profile_tab("Подписки и ссылки")
        self.advanced = QPushButton("Расширенные настройки профиля…")
        self.advanced.setMinimumHeight(40)
        self.advanced.clicked.connect(lambda: self.guard(self.edit_wireguard))
        file_group.addWidget(self.advanced)
        self.auto_server = QCheckBox("Автоподбор сервера того же протокола")
        self.auto_server.setChecked(bool(self.data.get("auto_server", False)))
        self.auto_server.setToolTip(
            "sing-box периодически сравнивает доступность и задержку VLESS или Hysteria в выбранной подписке."
        )
        sub_group.addWidget(self.auto_server)
        self.auto_refresh_subs_check = QCheckBox("Автообновление подписок")
        self.auto_refresh_subs_check.setChecked(bool(self.data.get("auto_refresh_subs", False)))
        self.auto_refresh_subs_check.setToolTip(
            "Тихо обновляет устаревшие подписки (старше 6 часов), когда VPN отключён."
        )
        sub_group.addWidget(self.auto_refresh_subs_check)
        self.sub_refresh = QPushButton("Обновить подписку")
        self.sub_refresh.setMinimumHeight(40)
        self.sub_refresh.clicked.connect(lambda: self.guard(self.refresh))
        sub_group.addWidget(self.sub_refresh)
        self.profile_tabs.currentChanged.connect(lambda _: self.update_profile_actions())

        def section(name):
            header = QPushButton("▸  " + name)
            header.setCheckable(True)
            header.setMinimumHeight(44)
            header.setStyleSheet("text-align: left; padding-left: 14px; font-weight: 600;")
            layout.addWidget(header)
            panel = QWidget()
            body = QVBoxLayout(panel)
            body.setContentsMargins(16, 5, 6, 8)
            body.setSpacing(10)
            layout.addWidget(panel)
            panel.hide()
            header.toggled.connect(panel.setVisible)
            header.toggled.connect(lambda opened: header.setText(("▾  " if opened else "▸  ") + tr(name)))
            return body

        for label, fn, group in (
            ("Импорт файла", self.file, file_group),
            ("Добавить ссылку или подписку", self.url, sub_group),
        ):
            button = QPushButton(label)
            button.clicked.connect(lambda _, callback=fn: self.guard(callback))
            button.setMinimumHeight(40)
            group.insertWidget(0, button)
            self._import_buttons.append(button)

        self.btn_paste_import = QPushButton("Вставить из буфера")
        self.btn_paste_import.setMinimumHeight(40)
        self.btn_paste_import.clicked.connect(lambda: self.guard(self.paste_from_clipboard))
        sub_group.insertWidget(1, self.btn_paste_import)

        routing = QFormLayout()
        self.route_mode = QComboBox()
        self.route_mode.setProperty("translate_items", True)
        for label, key in (
            ("Весь трафик", "full"),
            ("Гибрид · Zapret + VPN", "hybrid"),
            ("Только мой список", "list"),
            ("Авто · только недоступные сайты", "auto_probe"),
        ):
            self.route_mode.addItem(label, key)
        saved_mode = str(self.data.get("route_mode", "full"))
        if bool(self.data.get("auto_route_sites", False)) and saved_mode != "auto_probe":
            saved_mode = "auto_probe"
        self.route_mode.setCurrentIndex(max(0, self.route_mode.findData(saved_mode)))
        routing.addRow("Маршрутизация", self.route_mode)

        self.split_dns_check = QCheckBox("Split-DNS")
        self.split_dns_check.setChecked(bool(self.data.get("split_dns", True)))
        self.split_dns_check.setToolTip(
            "Российские и прямые домены идут через системный DNS, VPN-домены — через зашифрованный DNS внутри туннеля."
        )
        routing.addRow(self.split_dns_check)

        adblock_row = QHBoxLayout()
        adblock_row.setSpacing(8)
        self.adblock_check = QCheckBox("Блокировка рекламы (DNS)")
        self.adblock_list_combo = QComboBox()
        for ab_label, ab_key in (
            ("Фильтры AdGuard (sing-box)", "adguard"),
            ("Фильтры OISD (sing-box)", "oisd"),
            ("Фильтры HaGeZi (sing-box)", "hagezi"),
            ("Сервер AdGuard DNS (94.140.14.14)", "adguard_dns"),
        ):
            self.adblock_list_combo.addItem(ab_label, ab_key)
        saved_ab = bool(self.data.get("adblock", False))
        saved_ag = bool(self.data.get("adguard", False))
        saved_lists = self.data.get("adblock_lists")
        if saved_ab:
            self.adblock_check.setChecked(True)
            if isinstance(saved_lists, list) and saved_lists:
                idx_ab = self.adblock_list_combo.findData(str(saved_lists[0]).strip().lower())
                if idx_ab >= 0:
                    self.adblock_list_combo.setCurrentIndex(idx_ab)
        elif saved_ag:
            self.adblock_check.setChecked(True)
            idx_ag = self.adblock_list_combo.findData("adguard_dns")
            if idx_ag >= 0:
                self.adblock_list_combo.setCurrentIndex(idx_ag)
        else:
            self.adblock_check.setChecked(False)
        self.adblock_whitelist_edit = QLineEdit()
        saved_wl = self.data.get("adblock_whitelist")
        if isinstance(saved_wl, list):
            self.adblock_whitelist_edit.setText(", ".join(str(x) for x in saved_wl if str(x).strip()))
        elif isinstance(saved_wl, str):
            self.adblock_whitelist_edit.setText(saved_wl)
        self.adblock_whitelist_edit.setPlaceholderText("Белый список доменов (через запятую)")
        adblock_row.addWidget(self.adblock_check)
        adblock_row.addWidget(self.adblock_list_combo)
        adblock_row.addWidget(self.adblock_whitelist_edit, 1)
        routing.addRow(adblock_row)

        ks_row = QHBoxLayout()
        ks_row.setSpacing(8)
        self.kill_switch_check = QCheckBox("Kill Switch")
        self.kill_switch_check.setChecked(bool(self.data.get("kill_switch", False)))
        self.kill_switch_check.setToolTip(
            "Блокирует исходящий трафик мимо VPN через Брандмауэр Windows при активном подключении."
        )
        self.btn_reset_killswitch = QPushButton("Сбросить Kill Switch")
        self.btn_reset_killswitch.setObjectName("DangerBtn")
        self.btn_reset_killswitch.setToolTip(
            "Аварийно удаляет все правила Брандмауэра ZapretManager_KillSwitch_*."
        )
        self.btn_reset_killswitch.clicked.connect(self._on_reset_killswitch)
        ks_row.addWidget(self.kill_switch_check)
        ks_row.addStretch()
        ks_row.addWidget(self.btn_reset_killswitch)
        routing.addRow(ks_row)

        mixed_row = QHBoxLayout()
        mixed_row.setSpacing(8)
        self.mixed_proxy_check = QCheckBox("Прокси без TUN (SOCKS5/HTTP)")
        self.mixed_proxy_check.setChecked(bool(self.data.get("mixed_proxy", False)))
        self.mixed_proxy_check.setToolTip(
            "Запускает sing-box в режиме локального SOCKS5/HTTP mixed-прокси без системного TUN-адаптера."
        )
        self.mixed_port_edit = QLineEdit(str(self.data.get("mixed_port", "10808") or "10808"))
        self.mixed_port_edit.setMaximumWidth(84)
        self.mixed_port_edit.setPlaceholderText("10808")
        self.mixed_port_edit.setToolTip("Порт mixed-прокси (1024–65535).")
        self.mixed_lan_check = QCheckBox("Раздавать VPN по Wi-Fi (0.0.0.0)")
        self.mixed_lan_check.setChecked(bool(self.data.get("mixed_lan", False)))
        self.mixed_lan_check.setToolTip(
            "Открывает порт mixed-прокси в локальной сети (0.0.0.0) и добавляет правило брандмауэра."
        )
        mixed_row.addWidget(self.mixed_proxy_check)
        mixed_row.addWidget(QLabel("Порт:"))
        mixed_row.addWidget(self.mixed_port_edit)
        mixed_row.addWidget(self.mixed_lan_check)
        mixed_row.addStretch()
        routing.addRow(mixed_row)

        layout.addLayout(routing)
        self.lbl_rules_notice = QLabel(
            "Для профилей AmneziaWG и OpenVPN маршруты задаются внутри конфига (.conf/.ovpn). "
            "Доменная маршрутизация, гибрид, 91 прямой российский домен и исключения приложений "
            "работают на профилях sing-box (VLESS / Hysteria2 / WireGuard)."
        )
        self.lbl_rules_notice.setWordWrap(True)
        self.lbl_rules_notice.setStyleSheet("color: #FCD34D;")
        self.lbl_rules_notice.hide()
        layout.addWidget(self.lbl_rules_notice)
        self.split = QCheckBox("Направлять исключения напрямую")
        self.split.setChecked(bool(self.data.get("exclude_enabled", True)))
        layout.addWidget(self.split)

        apps_group = section("Приложения напрямую")
        self.apps = ExceptionList(False, self.data.get("apps_entries"), self.data.get("exclude_apps", ""))
        self.networks = QLineEdit(str(self.data.get("exclude_networks", "")))
        self.networks.setPlaceholderText("10.0.0.0/8")
        apps_group.addWidget(self.apps)
        pickers = QHBoxLayout()
        processes = QPushButton("Из запущенных…")
        processes.clicked.connect(self.pick_process)
        files = QPushButton("Выбрать EXE…")
        files.clicked.connect(self.pick_files)
        pickers.addWidget(processes)
        pickers.addWidget(files)
        apps_group.addLayout(pickers)

        self.sites = ExceptionList(True, self.data.get("sites_entries"), self.data.get("exclude_sites", ""))
        self.sites.setToolTip("Введите домены или вставьте ссылки через запятую. Поддомены тоже будут идти напрямую.")
        self.split.setToolTip(
            "Весь трафик идёт через VPN. Для профилей sing-box можно отправлять выбранные приложения, сайты и подсети напрямую."
        )
        processes.setToolTip("Добавить имя запущенного процесса в исключения VPN.")
        files.setToolTip("Добавить одно или несколько приложений в исключения по имени EXE.")
        self.apps.setToolTip("Все соединения этих приложений пойдут напрямую. Удалите имя, чтобы вернуть приложение в VPN.")
        self.networks.setToolTip("Укажите IP-подсети через запятую, например 192.168.1.0/24.")

        sites_group = section("Сайты напрямую")
        sites_group.addWidget(self.sites)
        self.default_sites = QPushButton("Список прямых сайтов по умолчанию…")
        self.default_sites.setMinimumHeight(40)
        self.default_sites.clicked.connect(lambda: self.guard(self.edit_default_sites))
        sites_group.addWidget(self.default_sites)
        self.probe_sites = QLineEdit(str(self.data.get("probe_sites", "")))
        self.probe_sites.setPlaceholderText("Сайты для автопроверки, например youtube.com, discord.com")
        self.probe_sites.setToolTip(
            "В режиме «Авто · только недоступные сайты» проверяет домены по HTTPS. Остальные сайты, .ru и .рф идут напрямую."
        )
        sites_group.addWidget(self.probe_sites)

        self.force_sites = ExceptionList(True, self.data.get("force_entries"), self.data.get("force_sites", ""))
        section("Всегда через VPN").addWidget(self.force_sites)
        section("Подсети напрямую").addWidget(self.networks)
        self.rule_widgets = [
            self.apps,
            self.networks,
            self.sites,
            self.probe_sites,
            processes,
            files,
        ]
        for control in self.rule_widgets:
            control.setMinimumHeight(40)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        layout.addStretch()

        for signal in (
            self.split_dns_check.toggled,
            self.adblock_check.toggled,
            self.adblock_list_combo.currentIndexChanged,
            self.adblock_whitelist_edit.editingFinished,
            self.kill_switch_check.toggled,
            self.mixed_proxy_check.toggled,
            self.mixed_port_edit.editingFinished,
            self.mixed_lan_check.toggled,
            self.route_mode.currentIndexChanged,
            self.force_sites.changed,
            self.probe_sites.editingFinished,
            self.auto_server.toggled,
            self.auto_refresh_subs_check.toggled,
            self.list.currentIndexChanged,
            self.split.toggled,
            self.apps.changed,
            self.networks.editingFinished,
            self.sites.changed,
        ):
            signal.connect(self.save)
        home.clicked.connect(lambda: self.guard(self.toggle))
        app = QApplication.instance()
        if app is not None:
            app.aboutToQuit.connect(self.shutdown)
        self._refresh_singbox_status()
        self.rebuild_profiles(reveal=True)
        self.sync()
        if self.auto_refresh_subs_check.isChecked():
            QTimer.singleShot(1500, self.refresh_stale_subscriptions)

    def _refresh_singbox_status(self) -> None:
        sb = resolve_sing_box_exe()
        downloaded_dir = (DATA / "bin").resolve()
        if sb is None:
            self.lbl_singbox.setText(
                f"{tr('Ядро VPN (sing-box-lx)')}: не установлено (VLESS / Hysteria2 / WireGuard / AmneziaWG)"
            )
            self.lbl_singbox.setStyleSheet("color: #FCD34D;")
            self.btn_dl_singbox.setText(tr("Скачать ядро с GitHub"))
            self.btn_dl_singbox.setEnabled(True)
            self.btn_del_singbox.hide()
            return

        ver_file = sb.parent / "sing-box-version.txt"
        ver = ""
        if ver_file.is_file():
            ver = ver_file.read_text(encoding="utf-8", errors="ignore").strip()
        label = f"v{ver}" if ver else "готов"
        flavor = get_sing_box_flavor(sb)
        is_downloaded = sb.parent == downloaded_dir

        if flavor == "sing-box-lx":
            self.lbl_singbox.setText(f"{tr('Ядро VPN (sing-box-lx)')}: {label} ({sb})")
            self.lbl_singbox.setStyleSheet("color: #6EE7B7;")
            self.btn_dl_singbox.setText(tr("Установлено"))
            self.btn_dl_singbox.setEnabled(False)
        else:
            self.lbl_singbox.setText(
                f"Ядро sing-box: {label} — обновите до sing-box-lx для гибрида на AmneziaWG"
            )
            self.lbl_singbox.setStyleSheet("color: #FCD34D;")
            self.btn_dl_singbox.setText(tr("Обновить до sing-box-lx"))
            self.btn_dl_singbox.setEnabled(True)

        self.btn_del_singbox.setVisible(is_downloaded)
        self.btn_del_singbox.setEnabled(is_downloaded)
        self.btn_del_singbox.setToolTip(tr("Удалить ядро"))

    def _on_download_singbox(self) -> None:
        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self._refresh_singbox_status()
            self.sync()
            self.status.setText(msg)
            self.owner.log(msg)
            self.owner.show_toast(msg, "ok" if ok else "error", 5000)
            if not ok:
                QMessageBox.warning(self, "sing-box-lx", msg)

        self.owner._run_async(
            download_sing_box_from_github,
            _done,
            busy_btn=self.btn_dl_singbox,
            busy_text="Скачивание sing-box-lx…",
            on_finally=self._refresh_singbox_status,
        )

    def _on_delete_singbox(self) -> None:
        if self.awg or self.proc.state() != QProcess.ProcessState.NotRunning:
            QMessageBox.warning(self, tr("Удалить ядро"), "Сначала отключите VPN перед удалением ядра.")
            return
        if (
            QMessageBox.question(
                self,
                tr("Удалить ядро"),
                "Удалить скачанное ядро VPN (sing-box-lx) из локальной папки?",
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        ok, msg = delete_downloaded_sing_box()
        self._refresh_singbox_status()
        self.sync()
        self.status.setText(msg)
        self.owner.log(msg)
        self.owner.show_toast(msg, "ok" if ok else "warn", 4200)

    def profile_tab(self, title):
        panel = QWidget()
        panel_layout = QVBoxLayout(panel)
        profiles = QListWidget()
        profiles.setMinimumHeight(205)
        profiles.currentItemChanged.connect(self.choose_profile)
        profiles.itemDoubleClicked.connect(lambda item: self.guard(lambda: self._on_profile_double_clicked(item)))
        panel_layout.addWidget(profiles)
        actions = QHBoxLayout()
        delete = QPushButton("Удалить профиль")
        delete.setMinimumHeight(40)
        delete.clicked.connect(self.delete_profile)
        actions.addWidget(delete)
        self._delete_buttons.append(delete)
        panel_layout.addLayout(actions)
        self.profile_tabs.addTab(panel, title)
        return profiles, actions

    def _on_profile_double_clicked(self, item) -> None:
        if item is not None:
            idx = item.data(Qt.ItemDataRole.UserRole)
            if idx is not None:
                self.list.setCurrentIndex(idx)
        running = self.proc.state() != QProcess.ProcessState.NotRunning
        if running and not self.awg and 0 <= self.list.currentIndex() < len(self.profiles):
            if self.list.currentIndex() != self._running_profile_index:
                self.switch_node()
                return
        self.toggle()

    def _on_register_warp(self) -> None:
        def _done(res: tuple[bool, dict, str]) -> None:
            ok, profile, msg = res
            self.status.setText(msg)
            self.owner.log(msg)
            if ok and profile:
                self.add([profile])
                self.owner.show_toast(msg, "ok", 5000)
            else:
                self.owner.show_toast(msg, "error", 5000)

        self.owner._run_async(
            warp_client.register_cloudflare_warp,
            _done,
            busy_btn=self.btn_add_warp,
            busy_text="Регистрация WARP…",
        )

    def _on_check_latency(self) -> None:
        if not self.profiles:
            self.owner.show_toast("Нет профилей для проверки задержки.", "info", 3000)
            return
        snapshot = list(self.profiles)

        def _done(results: dict[str, Optional[int]]) -> None:
            self._latency_map = dict(results)
            self.rebuild_profiles(reveal=False)
            reachable = sum(1 for v in results.values() if v is not None)
            msg = f"Задержки проверены: доступно {reachable} из {len(results)} узлов."
            self.status.setText(msg)
            self.owner.log(msg)
            self.owner.show_toast(msg, "ok" if reachable else "warn", 4000)

        self.owner._run_async(
            vpn_latency.probe_nodes_latency,
            _done,
            snapshot,
            busy_btn=self.btn_check_latency,
            busy_text="Проверка…",
        )

    def _select_fastest_from_latency(self) -> None:
        idx = vpn_subs.pick_fastest_profile_index(self.profiles, self._latency_map)
        if idx is None or not (0 <= idx < len(self.profiles)):
            msg = "Нет доступных узлов с измеренной задержкой."
            self.status.setText(msg)
            self.owner.log(msg)
            self.owner.show_toast(msg, "warn", 3500)
            return
        prof = self.profiles[idx]
        key = vpn_subs.profile_latency_key(prof)
        ms = self._latency_map.get(key)
        self.list.setCurrentIndex(idx)
        self.rebuild_profiles(reveal=True)
        msg = f"Выбран самый быстрый узел: {prof.get('name', '')} ({ms} ms)."
        self.status.setText(msg)
        self.owner.log(msg)
        self.owner.show_toast(msg, "ok", 4000)

    def _on_pick_fastest(self) -> None:
        if not self.profiles:
            self.owner.show_toast("Нет профилей для выбора самого быстрого узла.", "info", 3000)
            return
        if self._latency_map and vpn_subs.pick_fastest_profile_index(self.profiles, self._latency_map) is not None:
            self._select_fastest_from_latency()
            return
        snapshot = list(self.profiles)

        def _done(results: dict[str, Optional[int]]) -> None:
            self._latency_map = dict(results)
            self.rebuild_profiles(reveal=False)
            self._select_fastest_from_latency()

        self.owner._run_async(
            vpn_latency.probe_nodes_latency,
            _done,
            snapshot,
            busy_btn=self.btn_pick_fastest,
            busy_text="Поиск…",
        )

    def _update_sub_info_label(self) -> None:
        if not hasattr(self, "lbl_sub_info"):
            return
        index = self.list.currentIndex()
        if not (0 <= index < len(self.profiles)):
            self.lbl_sub_info.clear()
            self.lbl_sub_info.hide()
            return
        source = str(self.profiles[index].get("source") or "").strip()
        raw_meta = self._sub_meta.get(source) if source else None
        if not isinstance(raw_meta, dict):
            self.lbl_sub_info.clear()
            self.lbl_sub_info.hide()
            return
        info = vpn_subs.SubscriptionInfo.from_dict(source, raw_meta)
        summary = vpn_subs.format_subscription_summary(info)
        self.lbl_sub_info.setText(summary)
        self.lbl_sub_info.show()

    def _parse_mixed_port(self) -> int:
        raw = self.mixed_port_edit.text().strip() if hasattr(self, "mixed_port_edit") else "10808"
        if not raw:
            return 10808
        try:
            port = int(raw)
        except ValueError:
            raise ValueError("Порт mixed-прокси должен быть числом от 1024 до 65535.") from None
        if not (1024 <= port <= 65535):
            raise ValueError("Порт mixed-прокси должен быть в диапазоне 1024–65535.")
        return port

    @staticmethod
    def _resolve_mixed_lan_ip() -> str:
        try:
            from . import tg_lan
            entries = tg_lan.get_local_lan_entries()
            if entries:
                return str(entries[0][0])
        except Exception:
            pass
        return "0.0.0.0"

    def refresh_stale_subscriptions(self) -> None:
        if not self.auto_refresh_subs_check.isChecked():
            return
        if self.is_running() or self.connecting or self.routing_probe:
            return
        unique_sources: list[str] = []
        seen: set[str] = set()
        for prof in self.profiles:
            src = str(prof.get("source") or "").strip()
            if src and src not in seen and _is_safe_public_https_url(src):
                seen.add(src)
                unique_sources.append(src)
        for src in unique_sources:
            if src in self._auto_refresh_in_flight:
                continue
            raw_meta = self._sub_meta.get(src)
            updated_at = float(raw_meta.get("updated_at") or 0.0) if isinstance(raw_meta, dict) else 0.0
            if not vpn_subs.is_subscription_stale(updated_at):
                continue
            self._auto_refresh_in_flight.add(src)
            self.fetch(src, quiet=True)

    def _on_reset_killswitch(self) -> None:
        ok, msg = vpn_killswitch.disable_killswitch()
        if ok:
            self._killswitch_enabled = False
        self.status.setText(msg)
        self.owner.log(msg)
        self.owner.show_toast(msg, "ok" if ok else "warn", 4500)

    def _record_recent_profile(self, profile: dict) -> None:
        key = str(profile.get("id") or profile.get("name") or "").strip()
        if not key:
            return
        self._recent_profile_ids = [key] + [k for k in self._recent_profile_ids if k != key]
        self._recent_profile_ids = self._recent_profile_ids[:10]
        self.data["recent_profiles"] = list(self._recent_profile_ids)

    def current_status_summary(self) -> tuple[bool, bool, str]:
        running = bool(self.awg or self.proc.state() != QProcess.ProcessState.NotRunning)
        pending = bool(self.routing_probe or self.connecting)
        active_idx = (
            self._running_profile_index
            if (running and 0 <= self._running_profile_index < len(self.profiles))
            else self.list.currentIndex()
        )
        name = self.profiles[active_idx]["name"] if 0 <= active_idx < len(self.profiles) else ""
        return (running, pending, name)

    def get_quick_switch_nodes(self, limit: int = 5) -> list[dict[str, Any]]:
        running = self.is_running()
        cur_idx = self.list.currentIndex()
        candidates: list[tuple[tuple[int, int, int, int], dict[str, Any]]] = []
        for idx, p in enumerate(self.profiles):
            key = str(p.get("id") or p.get("name") or "")
            ms = self._latency_map.get(key)
            recent_pos = self._recent_profile_ids.index(key) if key in self._recent_profile_ids else 999
            is_active = running and (
                idx == self._running_profile_index
                or (self._running_profile_index < 0 and idx == cur_idx)
            )
            sort_key = (
                0 if ms is not None else 1,
                int(ms) if ms is not None else 999999,
                recent_pos,
                idx,
            )
            candidates.append(
                (
                    sort_key,
                    {
                        "index": idx,
                        "name": str(p.get("name") or ""),
                        "kind": str(p.get("kind") or ""),
                        "ms": ms,
                        "active": is_active,
                    },
                )
            )
        candidates.sort(key=lambda item: item[0])
        return [item[1] for item in candidates[: max(0, int(limit))]]

    def select_and_switch_node(self, index: int) -> None:
        if not (0 <= index < len(self.profiles)) or self.connecting or self.routing_probe:
            return
        self.list.setCurrentIndex(index)
        if self.is_running():
            if index == self._running_profile_index:
                self.owner.show_toast("Этот узел VPN уже активен.", "info", 2500)
                return
            self.switch_node()
        else:
            self.toggle()

    def switch_node(self) -> None:
        if self.connecting or self.routing_probe:
            return
        idx = self.list.currentIndex()
        if not (0 <= idx < len(self.profiles)):
            return
        target = self.profiles[idx]
        if self.awg:
            self.owner.show_toast("Для смены узла сначала отключите службу AmneziaWG.", "warn", 4000)
            return
        if self.proc.state() == QProcess.ProcessState.NotRunning:
            self.start_profile(target)
            return
        if target.get("kind") == "openvpn":
            self.owner.show_toast("Для переключения на OpenVPN сначала остановите текущий VPN.", "warn", 4000)
            return
        if hasattr(self.owner, "_suppress_watchdog"):
            self.owner._suppress_watchdog(15.0)
        self._switch_target_profile = target
        pid = self.proc.processId()
        self.status.setText(f"Переключение на «{target['name']}»…")
        self.proc.terminate()

        def _force_kill():
            if self.proc.state() != QProcess.ProcessState.NotRunning and self.proc.processId() == pid:
                self.proc.kill()

        QTimer.singleShot(2000, _force_kill)

    def is_running(self) -> bool:
        return bool(self.awg or self.proc.state() != QProcess.ProcessState.NotRunning)

    def get_direct_domains(self) -> tuple[str, ...]:
        domains: list[str] = []
        for entry in self.sites.entries:
            if entry.get("enabled") and entry.get("value"):
                domains.append(str(entry["value"]))
        for d in self.data.get("default_direct_sites", DEFAULT_DIRECT_SITES):
            if d and d not in domains:
                domains.append(str(d))
        return tuple(domains)

    def get_force_domains(self) -> tuple[str, ...]:
        return tuple(
            str(entry["value"])
            for entry in self.force_sites.entries
            if entry.get("enabled") and entry.get("value")
        )

    def add_force_domain(self, domain: str) -> tuple[bool, str]:
        cleaned = (domain or "").strip().lower()
        if not cleaned:
            return False, "Пустой домен."
        existing = {str(e.get("value") or "").strip().lower() for e in self.force_sites.entries}
        if cleaned in existing:
            return True, f"Домен {cleaned} уже есть в принудительном списке VPN."
        self.force_sites.add_values([cleaned])
        self.save()
        return True, f"Домен {cleaned} добавлен в список «Всегда через VPN»."

    def _adblock_whitelist_list(self) -> list[str]:
        raw = self.adblock_whitelist_edit.text().strip()
        if not raw:
            return []
        return [item.strip() for item in re.split(r"[,;\s]+", raw) if item.strip()]

    def choose_profile(self, item, _previous):
        if item is not None:
            self.list.setCurrentIndex(item.data(Qt.ItemDataRole.UserRole))

    def rebuild_profiles(self, reveal=False):
        selected = self.list.currentIndex()
        sources = {}
        last_group = None
        ordered = sorted(enumerate(self.profiles), key=lambda pair: pair[1].get("source", ""))
        with QSignalBlocker(self.file_profiles), QSignalBlocker(self.sub_profiles):
            self.file_profiles.clear()
            self.sub_profiles.clear()
            for index, profile in ordered:
                kind = profile["kind"]
                source = profile.get("source", "")
                is_sub = bool(source) or kind in ("vless", "vmess", "trojan", "shadowsocks", "tuic", "hysteria", "hysteria2")
                target = self.sub_profiles if is_sub else self.file_profiles
                if is_sub and source != last_group:
                    if source:
                        host = urllib.parse.urlsplit(source).hostname or "Сервер"
                        sources[source] = len(sources) + 1
                        title = f"Подписка {sources[source]} · {host}"
                    else:
                        title = tr("Отдельные серверы")
                    header = QListWidgetItem(title, target)
                    header.setFlags(Qt.ItemFlag.NoItemFlags)
                    header.setSizeHint(QSize(0, 30))
                    last_group = source
                protocol = {
                    "wireguard": "WireGuard",
                    "awg": "AmneziaWG",
                    "openvpn": "OpenVPN",
                    "vless": "VLESS",
                    "vmess": "VMess",
                    "trojan": "Trojan",
                    "shadowsocks": "Shadowsocks",
                    "tuic": "TUIC",
                    "hysteria": "Hysteria",
                    "hysteria2": "Hysteria 2",
                }.get(kind, kind)
                lat_key = str(profile.get("id") or profile.get("name") or "")
                badge = ""
                if lat_key in self._latency_map:
                    ms_val = self._latency_map[lat_key]
                    badge = f"  ·  {ms_val} ms" if ms_val is not None else "  ·  недоступен"
                item = QListWidgetItem(f"{profile['name']}  ·  {protocol}{badge}", target)
                item.setData(Qt.ItemDataRole.UserRole, index)
                item.setSizeHint(QSize(0, 42))
                if index == selected:
                    target.setCurrentItem(item)
                    if reveal:
                        self.profile_tabs.setCurrentIndex(int(is_sub))
        self.update_profile_actions()
        if hasattr(self.owner, "_sync_tray_menu"):
            self.owner._sync_tray_menu()

    def update_profile_actions(self):
        if not hasattr(self, "sub_refresh"):
            return
        index = self.list.currentIndex()
        self.sub_refresh.setEnabled(0 <= index < len(self.profiles) and bool(self.profiles[index].get("source")))

    def pick_process(self):
        dialog = ProcessPicker(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.guard(lambda: self.add_apps(dialog.selection()))

    def pick_files(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Выберите приложения", "", "Приложения (*.exe)")
        if paths:
            self.guard(lambda: self.add_apps([Path(path).name for path in paths]))

    def add_apps(self, additions):
        self.apps.add_values(additions)

    def edit_default_sites(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Сайты напрямую по умолчанию")
        dialog.resize(510, 480)
        layout = QVBoxLayout(dialog)
        hint = QLabel("По одному домену на строку. Включает поддомены. Пустой список отключает эти исключения.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        sites = QPlainTextEdit("\n".join(self.data.get("default_direct_sites", DEFAULT_DIRECT_SITES)))
        layout.addWidget(sites)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        reset = buttons.addButton("Восстановить список", QDialogButtonBox.ButtonRole.ResetRole)
        reset.clicked.connect(lambda: sites.setPlainText("\n".join(DEFAULT_DIRECT_SITES)))

        def save_sites():
            try:
                self.data["default_direct_sites"] = domain_suffixes(sites.toPlainText())
                self.save()
            except (ValueError, OSError) as exc:
                QMessageBox.warning(dialog, "Сайты напрямую", str(exc))
                return
            dialog.accept()

        buttons.accepted.connect(save_sites)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def edit_wireguard(self):
        index = self.list.currentIndex()
        awg_via_sb = sing_box_supports_awg()
        if index < 0:
            return
        profile = self.profiles[index]
        kind = profile["kind"]
        if not (kind == "wireguard" or (kind == "awg" and awg_via_sb)):
            return

        if kind == "wireguard":
            node = profile["node"]
            current = node.get("mtu", 1280)
            imported = profile.get("imported_mtu", current)
        else:
            parsed_awg = amneziawg(Path(profile["path"]).read_text("utf-8-sig"))
            imported = profile.get("imported_mtu", parsed_awg.get("mtu", 1280))
            current = profile.get("mtu", imported)

        dialog = QDialog(self)
        dialog.setWindowTitle("Расширенные настройки профиля")
        dialog.setMinimumWidth(420)
        layout = QFormLayout(dialog)
        layout.addRow("Профиль", QLabel(profile["name"]))
        mtu = QSpinBox()
        mtu.setRange(min(1280, current, imported), max(9000, current, imported))
        mtu.setValue(current)
        mtu.setSuffix(" байт")
        layout.addRow("MTU", mtu)

        presets = QHBoxLayout()
        for value in (1280, 1380, 1400, 1420):
            preset = QPushButton(str(value))
            preset.clicked.connect(lambda _, size=value: mtu.setValue(size))
            presets.addWidget(preset)
        layout.addRow("Размеры для проверки", presets)
        reset = QPushButton(f"Вернуть значение при импорте ({imported})")
        reset.clicked.connect(lambda: mtu.setValue(imported))
        layout.addRow(reset)

        hint = QLabel("MTU применяется к WireGuard/AmneziaWG и виртуальному интерфейсу sing-box при следующем подключении.")
        hint.setWordWrap(True)
        layout.addRow(hint)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Save).setText(tr("Сохранить"))
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(tr("Отмена"))
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        if kind == "wireguard":
            updated = {**profile, "node": {**profile["node"], "mtu": mtu.value()}, "imported_mtu": imported}
        else:
            updated = {**profile, "mtu": mtu.value(), "imported_mtu": imported}
        self.profiles[index] = updated
        try:
            self.save()
        except OSError:
            self.profiles[index] = profile
            raise

    def delete_profile(self):
        visible = self.file_profiles if self.profile_tabs.currentIndex() == 0 else self.sub_profiles
        item = visible.currentItem()
        if item is None:
            return
        index = item.data(Qt.ItemDataRole.UserRole)
        if index is None:
            return
        profile = self.profiles[index]
        if QMessageBox.question(self, "Удалить профиль", f"Удалить «{profile['name']}»?") != QMessageBox.StandardButton.Yes:
            return
        self.profiles.pop(index)
        self.list.blockSignals(True)
        self.list.removeItem(index)
        self.list.blockSignals(False)
        self.rebuild_profiles(reveal=True)
        self.save()
        path = Path(profile.get("path", ""))
        if path.parent == DATA and path.suffix in (".ovpn", ".conf"):
            path.unlink(missing_ok=True)

    def guard(self, fn):
        try:
            fn()
        except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
            QMessageBox.warning(self, "VPN", str(exc))

    def _is_adguard_dns_enabled(self) -> bool:
        return self.adblock_check.isChecked() and self.adblock_list_combo.currentData() == "adguard_dns"

    def _is_adblock_rules_enabled(self) -> bool:
        return self.adblock_check.isChecked() and self.adblock_list_combo.currentData() in (
            "adguard",
            "oisd",
            "hagezi",
        )

    def save(self, *_):
        ab_key = str(self.adblock_list_combo.currentData() or "adguard").strip().lower()
        ab_rules = ab_key in ("adguard", "oisd", "hagezi")
        mode_val = str(self.route_mode.currentData() or "full")
        self.data.update(
            index=self.list.currentIndex(),
            adguard=self._is_adguard_dns_enabled(),
            split_dns=self.split_dns_check.isChecked(),
            adblock=self._is_adblock_rules_enabled(),
            adblock_lists=[ab_key] if ab_rules else list(self.data.get("adblock_lists", ["adguard"])),
            adblock_whitelist=self._adblock_whitelist_list(),
            kill_switch=self.kill_switch_check.isChecked(),
            mixed_proxy=self.mixed_proxy_check.isChecked(),
            mixed_port=self.mixed_port_edit.text().strip() or "10808",
            mixed_lan=self.mixed_lan_check.isChecked(),
            auto_refresh_subs=self.auto_refresh_subs_check.isChecked(),
            sub_meta=dict(self._sub_meta),
            route_mode=mode_val,
            force_entries=self.force_sites.entries,
            auto_server=self.auto_server.isChecked(),
            auto_route_sites=(mode_val == "auto_probe"),
            probe_sites=self.probe_sites.text(),
            exclude_enabled=self.split.isChecked(),
            apps_entries=self.apps.entries,
            sites_entries=self.sites.entries,
            exclude_apps=self.apps.text(),
            exclude_networks=self.networks.text(),
            exclude_sites=self.sites.text(),
            active_awg=self.awg,
            recent_profiles=list(self._recent_profile_ids[:10]),
        )
        try:
            DATA.mkdir(parents=True, exist_ok=True)
            dpapi.restrict_path_acl(DATA)
        except Exception:
            pass
        protected = dpapi.protect_json_secrets(self.data)
        atomic_write_text(STORE, json.dumps(protected, ensure_ascii=False, indent=2), encoding="utf-8")
        self.sync()

    def sync(self):
        running = bool(self.awg or self.proc.state() != QProcess.ProcessState.NotRunning)
        pending = self.routing_probe or self.connecting
        label = tr("Подключение VPN…" if pending else "Выключить VPN" if running else "Включить VPN")
        self.home.setText(label + " · " + (self.list.currentText() or tr("выберите профиль")))
        btn_role = "WarnBtn" if pending else ("DangerSolidBtn" if running else "PrimaryBtn")
        if self.home.objectName() != btn_role:
            self.home.setObjectName(btn_role)
            self.home.style().unpolish(self.home)
            self.home.style().polish(self.home)
        self.owner.vpn_start_progress.setVisible(pending)
        index = self.list.currentIndex()
        self.home.setEnabled(not pending)
        self.active_profile.setText(tr("Выбранный профиль") + " · " + (self.list.currentText() or tr("выберите профиль")))
        self._update_sub_info_label()
        self.update_profile_actions()
        if hasattr(self.owner, "_sync_tray_menu"):
            self.owner._sync_tray_menu()
        other_list = self.sub_profiles if self.profile_tabs.currentIndex() == 0 else self.file_profiles
        other = other_list.currentItem()
        if other is not None and other.data(Qt.ItemDataRole.UserRole) != index:
            with QSignalBlocker(other_list):
                other_list.setCurrentRow(-1)
        awg_via_sb = sing_box_supports_awg()
        sel_kind = self.profiles[index]["kind"] if 0 <= index < len(self.profiles) else ""
        can_edit_mtu = sel_kind == "wireguard" or (sel_kind == "awg" and awg_via_sb)
        self.advanced.setEnabled(can_edit_mtu and not running)
        self.advanced.setToolTip(
            "Настроить MTU выбранного профиля" if can_edit_mtu else "Выберите профиль WireGuard или AmneziaWG (с sing-box-lx)"
        )
        supports_rules = (
            index < 0
            or index >= len(self.profiles)
            or (sel_kind != "openvpn" and (sel_kind != "awg" or awg_via_sb))
        )
        if not supports_rules:
            if sel_kind == "awg":
                self.lbl_rules_notice.setText(
                    "Нажмите «Скачать ядро с GitHub» (sing-box-lx) или «Обновить до sing-box-lx» выше — "
                    "и для AmneziaWG тоже заработают Гибрид · Zapret + VPN, 91 прямой российский домен, "
                    "исключения по приложениям и AdGuard DoH."
                )
            else:
                self.lbl_rules_notice.setText(
                    "Для профилей OpenVPN маршруты задаются внутри .ovpn. "
                    "Доменная маршрутизация, гибрид и исключения приложений работают в sing-box-lx."
                )
        self.lbl_rules_notice.setVisible(not supports_rules)
        editable = (not running) and (not pending)
        self.split.setEnabled(supports_rules and editable)
        self.route_mode.setEnabled(supports_rules and editable)
        self.split_dns_check.setEnabled(supports_rules and editable)
        self.adblock_check.setEnabled(editable)
        self.adblock_list_combo.setEnabled(editable and self.adblock_check.isChecked())
        self.adblock_whitelist_edit.setEnabled(
            supports_rules and editable and self._is_adblock_rules_enabled()
        )
        is_mixed = self.mixed_proxy_check.isChecked()
        self.kill_switch_check.setEnabled(supports_rules and editable and not is_mixed)
        self.mixed_proxy_check.setEnabled(supports_rules and editable)
        self.mixed_port_edit.setEnabled(supports_rules and editable and is_mixed)
        self.mixed_lan_check.setEnabled(supports_rules and editable and is_mixed)
        self.auto_refresh_subs_check.setEnabled(editable)
        self.force_sites.setEnabled(supports_rules and editable)
        for widget in self.rule_widgets:
            widget.setEnabled(supports_rules and editable and self.split.isChecked())
        default_cnt = len(self.data.get("default_direct_sites", DEFAULT_DIRECT_SITES))
        self.default_sites.setEnabled(editable)
        self.default_sites.setToolTip(f"Текущих доменов по умолчанию: {default_cnt}")
        is_auto_probe = self.route_mode.currentData() == "auto_probe"
        self.probe_sites.setVisible(is_auto_probe)
        self.probe_sites.setEnabled(supports_rules and editable and is_auto_probe)
        self.auto_server.setEnabled(editable)
        self.btn_add_warp.setEnabled(editable)
        self.btn_paste_import.setEnabled(editable)
        for btn in self._import_buttons:
            btn.setEnabled(editable)
        for btn in self._delete_buttons:
            btn.setEnabled(editable)
        if not editable:
            self.sub_refresh.setEnabled(False)
        can_switch = (
            running
            and not self.awg
            and not pending
            and 0 <= index < len(self.profiles)
            and index != self._running_profile_index
        )
        self.btn_switch_node.setVisible(running and not self.awg)
        self.btn_switch_node.setEnabled(can_switch)
        self.btn_check_latency.setEnabled(not pending)
        self.btn_pick_fastest.setEnabled(not pending and bool(self.profiles))
        self.btn_reset_killswitch.setEnabled(True)
        if hasattr(self.owner, "_sync_tray_menu"):
            self.owner._sync_tray_menu()

    def add(self, profiles, source=""):
        for p in profiles:
            p["source"] = source
        if source:
            for i in reversed(range(len(self.profiles))):
                if self.profiles[i].get("source") == source:
                    self.profiles.pop(i)
        self.profiles.extend(profiles)
        self.list.blockSignals(True)
        self.list.clear()
        self.list.addItems([p["name"] for p in self.profiles])
        self.list.setCurrentIndex(len(self.profiles) - len(profiles))
        self.list.blockSignals(False)
        self.rebuild_profiles(reveal=True)
        self.save()

    def file(self):
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Импорт VPN",
            "",
            "VPN (*.conf *.ovpn *.txt *.json *.yaml *.yml)",
        )
        if not filename:
            return
        path = Path(filename)
        raw = path.read_text("utf-8-sig")
        if path.suffix.lower() == ".ovpn":
            check_openvpn(raw)
            target = DATA / (uuid4().hex + ".ovpn")
            target.write_text(raw, "utf-8")
            p = dict(name=path.stem, kind="openvpn", path=str(target), directory=str(path.parent))
        elif "[interface]" in raw.lower():
            if re.search(r"(?im)^\s*(PreUp|PostUp|PreDown|PostDown)\s*=", raw):
                raise ValueError("Команды в конфиге туннеля не поддерживаются")
            if re.search(r"(?im)^\s*(Jc|Jmin|S[1-4]|H[1-4]|I[1-5]|HeaderProtectionKey|ContentPaddingAddition|RandomTrailers|DisableCookies|RekeyAfterTime|RekeyTimeout|RejectAfterTime|KeepaliveTimeout|MaxHandshakeAttempts)\s*=", raw):
                target = DATA / ("sm" + uuid4().hex[:12] + ".conf")
                target.write_text(raw, "utf-8")
                p = dict(name=path.stem, kind="awg", path=str(target))
            else:
                node = wireguard(raw)
                p = dict(name=path.stem, kind="wireguard", node=node, imported_mtu=node["mtu"])
                node["mtu"] = 1280
        else:
            profiles, skipped = parse_multi_import(raw)
            self.add(profiles)
            self.status.setText(f"Импортировано {len(profiles)}, пропущено {skipped}")
            return
        self.add([p])

    def paste_from_clipboard(self):
        cb = QApplication.clipboard()
        text = (cb.text() if cb is not None else "").strip()
        if not text:
            raise ValueError("Буфер обмена пуст.")
        if text.lower().startswith("happ://add/"):
            text = text[len("happ://add/") :]
            if not text.startswith("https://"):
                text = urllib.parse.unquote(text)
        if text.startswith("https://"):
            self.fetch(text)
            return
        profiles, skipped = parse_multi_import(text)
        self.add(profiles)
        self.status.setText(f"Импортировано {len(profiles)}, пропущено {skipped}")
        self.owner.show_toast(f"Импортировано {len(profiles)}, пропущено {skipped}", "ok", 4000)

    def url(self):
        url, ok = QInputDialog.getText(self, "VPN", "HTTPS-подписка или ссылка на узел")
        if ok and url.strip():
            url = url.strip()
            if url.lower().startswith("happ://add/"):
                url = url[len("happ://add/") :]
                if not url.startswith("https://"):
                    url = urllib.parse.unquote(url)
            if url.startswith("https://"):
                self.fetch(url.strip())
            else:
                profiles, skipped = parse_multi_import(url.strip())
                self.add(profiles)
                self.status.setText(f"Импортировано {len(profiles)}, пропущено {skipped}")

    def refresh(self):
        i = self.list.currentIndex()
        source = self.profiles[i].get("source") if i >= 0 else None
        if not source:
            raise ValueError("Выберите профиль из подписки")
        self.fetch(source)

    def fetch(self, source, quiet=False):
        def done(result):
            self._auto_refresh_in_flight.discard(source)
            if isinstance(result, tuple) and len(result) == 3:
                profiles, skipped, meta = result
            else:
                profiles, skipped = result
                meta = None
            if self.proc.state() != QProcess.ProcessState.NotRunning or self.awg:
                if not quiet:
                    self.status.setText("Для изменения списка отключите VPN и повторите обновление")
                return
            if isinstance(meta, dict):
                self._sub_meta[source] = dict(meta)
                self.data["sub_meta"] = self._sub_meta
            self.add(profiles, source)
            if not quiet:
                msg = f"Получено {len(profiles)}, пропущено {skipped}"
                if isinstance(meta, dict):
                    summary = vpn_subs.format_subscription_summary(
                        vpn_subs.SubscriptionInfo.from_dict(source, meta)
                    )
                    if summary and summary != "Подписка без данных о квоте":
                        msg = f"{msg} • {summary}"
                self.status.setText(msg)
            else:
                self.owner.log(f"Подписка обновлена: {len(profiles)} узлов ({source})")

        def _cleanup():
            self._auto_refresh_in_flight.discard(source)

        self.owner._run_async(download_with_meta, done, source, on_finally=_cleanup)

    def awg_cmd(self, *args):
        exe = PROGRAMS / "AmneziaWG" / "amneziawg.exe"
        if not exe.is_file():
            raise FileNotFoundError("AmneziaWG не найден в Program Files\\AmneziaWG\\amneziawg.exe")
        subprocess.run(
            [str(exe), *args],
            check=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=30,
        )

    def toggle(self):
        if self.connecting or self.routing_probe:
            return
        if self.awg:
            if hasattr(self.owner, "_notify_watchdog_intentional"):
                self.owner._notify_watchdog_intentional("vpn", False)
            tunnel_name = self.awg
            self.connecting = True
            self.status.setText("Отключается AmneziaWG…")
            self.sync()

            def _stop_awg():
                self.awg_cmd("/uninstalltunnelservice", tunnel_name)
                (DATA / "runtime" / f"{tunnel_name}.conf").unlink(missing_ok=True)
                return True

            def _stop_awg_done(_res):
                self.awg = ""
                self.connecting = False
                self.status.setText("AmneziaWG отключён.")
                self.save()

            def _stop_awg_fail():
                self.connecting = False
                self.sync()

            self.owner._run_async(_stop_awg, _stop_awg_done, on_finally=_stop_awg_fail)
            return

        if self.proc.state() != QProcess.ProcessState.NotRunning:
            if hasattr(self.owner, "_notify_watchdog_intentional"):
                self.owner._notify_watchdog_intentional("vpn", False)
            self._switch_target_profile = None
            self.clear_credentials()
            pid = self.proc.processId()
            self.proc.terminate()
            self.status.setText("Останавливается VPN…")

            def _force_kill():
                if self.proc.state() != QProcess.ProcessState.NotRunning and self.proc.processId() == pid:
                    self.proc.kill()

            QTimer.singleShot(2000, _force_kill)
            return

        i = self.list.currentIndex()
        if i < 0:
            self.owner._switch_page(getattr(self.owner, "_vpn_tab_index", 6))
            return
        if not self.owner._ensure_admin_ui():
            return
        p = self.profiles[i]
        allow_precheck = p["kind"] != "openvpn" and (p["kind"] != "awg" or sing_box_supports_awg())
        if self.route_mode.currentData() == "auto_probe" and allow_precheck:
            domains = [
                d
                for d in domain_suffixes(self.probe_sites.text())
                if d not in ("ru", "xn--p1ai") and not d.endswith((".ru", ".xn--p1ai"))
            ]
            if not domains:
                raise ValueError("Добавьте сайты для проверки в разделе «Сайты напрямую».")
            if len(domains) > 40:
                raise ValueError("Для автотуннелирования можно проверить до 40 сайтов за подключение.")
            self.routing_probe = True
            self.status.setText("Проверяется доступ к сайтам без VPN…")
            self.sync()

            def after_probe(result):
                self.routing_probe = False
                self.sync()
                if isinstance(result, str):
                    self.status.setText("Проверка доступности не выполнена: " + result)
                    return
                self.guard(lambda: self.start_profile(p, result))

            self.owner._run_async(find_unreachable_sites, after_probe, domains)
            return
        self.start_profile(p)

    def diagnostic_state(self):
        index = self.list.currentIndex()
        profile = self.profiles[index] if 0 <= index < len(self.profiles) else {}
        return {
            "vpn_running": bool(self.awg or self.proc.state() == QProcess.ProcessState.Running),
            "protocol": profile.get("kind"),
            "routing": self.route_mode.currentData(),
            "split": self.split.isChecked(),
            "adguard": self._is_adguard_dns_enabled(),
        }

    def start_profile(self, p, automatic_sites=None):
        self._record_recent_profile(p)
        if hasattr(self.owner, "_notify_watchdog_intentional"):
            self.owner._notify_watchdog_intentional("vpn", True)
        record("vpn_start_requested", **self.diagnostic_state())
        if p["kind"] == "awg" and not sing_box_supports_awg():
            if resolve_amneziawg_exe() is None:
                raise ValueError(
                    "Чтобы запускать AmneziaWG (включая гибридный режим и 91 российский домен), "
                    "нажмите «Скачать ядро с GitHub» / «Обновить до sing-box-lx» вверху вкладки VPN."
                )
            source = Path(p["path"])
            target = source
            if self._is_adguard_dns_enabled():
                runtime = DATA / "runtime"
                runtime.mkdir(exist_ok=True)
                target = runtime / source.name
                target.write_text(awg_adguard(source.read_text("utf-8-sig")), "utf-8")
            tunnel_name = Path(p["path"]).stem
            self.connecting = True
            self.status.setText("Запускается AmneziaWG…")
            self.sync()

            def _start_awg():
                self.awg_cmd("/installtunnelservice", str(target))
                return tunnel_name

            def _start_awg_done(tname: str):
                self.awg = tname
                self.save()
                QTimer.singleShot(800, lambda name=self.awg: self.check_awg_notice(name))

            def _start_awg_err():
                if not self.awg:
                    self.connecting = False
                    self.sync()

            self.owner._run_async(_start_awg, _start_awg_done, on_finally=_start_awg_err)
            return

        use_mixed = False
        mixed_port = 10808
        mixed_lan = False
        self._mixed_proxy_endpoint = ""
        if p["kind"] == "openvpn":
            exe = PROGRAMS / "OpenVPN" / "bin" / "openvpn.exe"
            args = ["--config", p["path"], "--script-security", "1"]
            raw = Path(p["path"]).read_text("utf-8-sig")
            check_openvpn(raw)
            if self._is_adguard_dns_enabled():
                args.extend(["--pull-filter", "ignore", "dhcp-option DNS", "--pull-filter", "ignore", "dns "])
                for server in ADGUARD_SERVERS:
                    args.extend(["--dhcp-option", "DNS", server])
            if re.search(r"(?im)^\s*auth-user-pass[ \t]*$", raw) and "<auth-user-pass>" not in raw.lower():
                username, ok = QInputDialog.getText(self, "OpenVPN", "Имя пользователя")
                if not ok:
                    return
                password, ok = QInputDialog.getText(self, "OpenVPN", "Пароль", QLineEdit.EchoMode.Password)
                if not ok:
                    return
                self.credential_file = DATA / (uuid4().hex + ".tmp")
                self.credential_file.write_text(username + "\n" + password + "\n", "utf-8")
                args.extend(["--auth-user-pass", str(self.credential_file)])
            self.proc.setWorkingDirectory(p.get("directory", str(Path(p["path"]).parent)))
        else:
            exe = resolve_sing_box_exe()
            if exe is None:
                msg = "Ядро sing-box-lx не найдено. Нажмите «Скачать ядро с GitHub» во вкладке VPN."
                self.owner._switch_page(getattr(self.owner, "_vpn_tab_index", 6))
                raise ValueError(msg)
            run_profile = p
            if p["kind"] == "awg":
                awg_node = amneziawg(Path(p["path"]).read_text("utf-8-sig"))
                if p.get("mtu"):
                    awg_node["mtu"] = int(p["mtu"])
                run_profile = {**p, "node": awg_node}
            candidates = []
            if self.auto_server.isChecked() and run_profile["kind"] in ("vless", "hysteria", "hysteria2"):
                candidates = [
                    profile
                    for profile in self.profiles
                    if profile["kind"] == run_profile["kind"] and profile.get("source") == run_profile.get("source")
                ]
            target = DATA / "active.json"
            ab_key = str(self.adblock_list_combo.currentData() or "adguard").strip().lower()
            raw_mode = str(self.route_mode.currentData() or "full")
            cfg_mode = "full" if raw_mode == "auto_probe" else raw_mode
            use_mixed = self.mixed_proxy_check.isChecked()
            mixed_lan = self.mixed_lan_check.isChecked() if use_mixed else False
            mixed_port = self._parse_mixed_port() if use_mixed else 10808
            cfg_kwargs: dict[str, Any] = dict(
                sites=",".join(self.data.get("default_direct_sites", DEFAULT_DIRECT_SITES)),
                site_entries=self.sites.entries,
                candidates=candidates,
                automatic_sites=automatic_sites,
                mode=cfg_mode,
                force_entries=self.force_sites.entries,
                adguard=self._is_adguard_dns_enabled(),
                split_dns=self.split_dns_check.isChecked(),
                adblock=self._is_adblock_rules_enabled(),
                adblock_lists=(ab_key,) if self._is_adblock_rules_enabled() else (),
                adblock_whitelist=tuple(self._adblock_whitelist_list()),
                kill_switch=(False if use_mixed else self.kill_switch_check.isChecked()),
            )
            if use_mixed:
                cfg_kwargs.update(
                    mixed_proxy=True,
                    mixed_port=mixed_port,
                    mixed_lan=mixed_lan,
                )
            cfg_payload = config(
                run_profile,
                self.split.isChecked(),
                self.apps.text(),
                self.networks.text(),
                **cfg_kwargs,
            )
            if use_mixed:
                display_host = self._resolve_mixed_lan_ip() if mixed_lan else "127.0.0.1"
                self._mixed_proxy_endpoint = f"{display_host}:{mixed_port}"
                if mixed_lan:
                    from . import vpn_config as _vpn_cfg
                    ensure_fw = getattr(_vpn_cfg, "ensure_vpn_mixed_firewall_rule", None)
                    if callable(ensure_fw):
                        ok_fw, msg_fw = ensure_fw(mixed_port)
                        self.owner.log(msg_fw)
                        if not ok_fw:
                            self.owner.show_toast(msg_fw, "warn", 4500)
            atomic_write_text(target, json.dumps(cfg_payload, ensure_ascii=False, indent=2), encoding="utf-8")
            args = ["run", "-c", str(target)]

        if not exe.exists():
            self.clear_credentials()
            if self._killswitch_enabled:
                vpn_killswitch.disable_killswitch(full_sweep=False)
                self._killswitch_enabled = False
            raise ValueError("Компонент не установлен: " + str(exe))

        if p["kind"] != "openvpn" and not use_mixed and self.kill_switch_check.isChecked():
            server_ips = _resolve_profile_server_ips(run_profile)
            ok_ks, msg_ks = vpn_killswitch.enable_killswitch(server_ips, tun_interface="ZapretManager")
            if not ok_ks:
                self.clear_credentials()
                raise ValueError(msg_ks)
            self._killswitch_enabled = True
            self.owner.log(msg_ks)

        self.proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.proc.setStandardOutputFile(str(DATA / "vpn.log"))
        self.proc.start(str(exe), args)
        if not self.proc.waitForStarted(3000):
            self.clear_credentials()
            if self._killswitch_enabled:
                vpn_killswitch.disable_killswitch(full_sweep=False)
                self._killswitch_enabled = False
            raise ValueError(self.proc.errorString())
        try:
            self._running_profile_index = self.profiles.index(p)
        except ValueError:
            self._running_profile_index = self.list.currentIndex()
        self.connecting = True
        if self._mixed_proxy_endpoint:
            self.status.setText(f"Запускается SOCKS5/HTTP прокси: {self._mixed_proxy_endpoint}…")
        else:
            self.status.setText("Запускается VPN…")
        pid = self.proc.processId()
        QTimer.singleShot(700, lambda: self.check_start_notice(p["kind"], pid))
        self.sync()

    def check_start_notice(self, kind, pid, attempt=0):
        if self.proc.state() != QProcess.ProcessState.Running or self.proc.processId() != pid:
            return
        try:
            with (DATA / "vpn.log").open("rb") as stream:
                log = stream.read(1024 * 1024)
        except OSError:
            log = b""
        marker, message = {
            "openvpn": (b"Initialization Sequence Completed", "OpenVPN подключён"),
            "wireguard": (b"received handshake response", "WireGuard подключён"),
            "awg": (b"sing-box started", "AmneziaWG (sing-box-lx) подключён"),
        }.get(kind, (b"sing-box started", "Интерфейс VPN готов"))
        searchable_log = log.lower() if kind == "wireguard" else log
        if marker in searchable_log:
            if kind == "openvpn":
                self.clear_credentials()
            self.finish_connecting(message, True)
        elif attempt < 36:
            QTimer.singleShot(700, lambda: self.check_start_notice(kind, pid, attempt + 1))
        else:
            if kind == "openvpn":
                self.clear_credentials()
            self.finish_connecting("Подключение пока не подтверждено. Подробности в журнале VPN.", False)

    def check_awg_notice(self, name, attempt=0):
        if self.awg != name or not self.connecting:
            return
        try:
            state = psutil.win_service_get("AmneziaWGTunnel$" + name).status()
        except (OSError, psutil.Error):
            state = None
        if state == "running":
            self.finish_connecting("Служба AmneziaWG запущена", True)
        elif attempt < 20:
            QTimer.singleShot(700, lambda: self.check_awg_notice(name, attempt + 1))
        else:
            self.finish_connecting("Служба AmneziaWG пока не подтвердила запуск.", False)

    def finish_connecting(self, message, ok):
        self.connecting = False
        if ok and self._mixed_proxy_endpoint:
            message = f"Прокси готов (SOCKS5/HTTP): {self._mixed_proxy_endpoint}"
        self.status.setText(message)
        self.owner.show_toast(message, "ok" if ok else "warn", 4500)
        self.sync()

    def _on_proc_error(self, _error):
        self.clear_credentials()
        self.status.setText("Ошибка запуска VPN")

    def clear_credentials(self):
        if self.credential_file:
            dpapi.secure_delete_file(self.credential_file)
            self.credential_file = None

    def finished(self, code, *_):
        self.connecting = False
        self._running_profile_index = -1
        record("vpn_process_exit", exit_code=code, **self.diagnostic_state())
        self.clear_credentials()
        next_profile = self._switch_target_profile
        self._switch_target_profile = None
        if next_profile is None and self._killswitch_enabled:
            vpn_killswitch.disable_killswitch(full_sweep=False)
            self._killswitch_enabled = False
        self.status.setText(f"Процесс VPN завершён ({code}). Журнал: {DATA / 'vpn.log'}")
        self.sync()
        if next_profile is not None:
            def _switch_start() -> None:
                try:
                    self.start_profile(next_profile)
                except Exception:
                    if self._killswitch_enabled and self.proc.state() != QProcess.ProcessState.Running:
                        vpn_killswitch.disable_killswitch(full_sweep=False)
                        self._killswitch_enabled = False
                    raise

            self.guard(_switch_start)

    def shutdown(self):
        self.connecting = False
        self._switch_target_profile = None
        self._running_profile_index = -1
        if self.awg:
            try:
                self.awg_cmd("/uninstalltunnelservice", self.awg)
                (DATA / "runtime" / f"{self.awg}.conf").unlink(missing_ok=True)
                self.awg = ""
                self.save()
            except Exception:
                pass
        if self.proc.state() != QProcess.ProcessState.NotRunning:
            self.proc.terminate()
            if not self.proc.waitForFinished(2000):
                self.proc.kill()
                self.proc.waitForFinished(1500)
        if self._killswitch_enabled:
            try:
                vpn_killswitch.disable_killswitch(full_sweep=False)
            except Exception:
                pass
            self._killswitch_enabled = False
        self.clear_credentials()
