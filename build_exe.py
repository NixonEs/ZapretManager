from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from zapret_gui import APP_VERSION
from zapret_gui.backend import get_local_version

ASSETS_DIR = ROOT / "assets"
VENDOR_ZAPRET_DIR = ROOT / "vendor" / "zapret-2.0.0"
VENDOR_TG_PROXY_DIR = ROOT / "vendor" / "tg-proxy"
VENDOR_VPN_DIR = ROOT / "vendor" / "vpn"
DIST_DIR = ROOT / "dist"
STAGE_DIST_DIR = ROOT / "build" / "dist_stage"
APP_DIR = STAGE_DIST_DIR / "ZapretManager"
FINAL_APP_DIR = DIST_DIR / "ZapretManager"
BUNDLED_ZAPRET_DIR = APP_DIR / "zapret"
BUNDLED_TG_PROXY_DIR = APP_DIR / "tg-proxy"
BUNDLED_VPN_DIR = APP_DIR / "vpn"
ZIP_PATH = DIST_DIR / f"ZapretManager-v{APP_VERSION}-portable.zip"
SHA256_PATH = DIST_DIR / "SHA256SUMS.txt"
ALLOWED_TEMPLATE_LINES = {
    "list-exclude-user.txt": {
        "rutube.ru",
        "dzen.ru",
        "avito.ru",
        "pochta.ru",
        "nspk.ru",
        "raiffeisen.ru",
        "yoomoney.ru",
        "aliexpress.ru",
        "4pda.to",
        "dtf.ru",
        "rustore.ru",
    },
    "list-general-user.txt": {"domain.example.abc"},
    "ipset-exclude-user.txt": {"203.0.113.113/32"},
}

EXCLUDES = [
    "PySide6.QtWebEngine",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.Qt3DInput",
    "PySide6.Qt3DLogic",
    "PySide6.Qt3DAnimation",
    "PySide6.Qt3DExtras",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtQuick3D",
    "PySide6.QtQml",
    "PySide6.QtQmlModels",
    "PySide6.QtQmlWorkerScript",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtSpatialAudio",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.QtGraphs",
    "PySide6.QtBluetooth",
    "PySide6.QtNfc",
    "PySide6.QtPositioning",
    "PySide6.QtLocation",
    "PySide6.QtSensors",
    "PySide6.QtSerialPort",
    "PySide6.QtSql",
    "PySide6.QtTest",
    "PySide6.QtNetwork",
    "PySide6.QtNetworkAuth",
    "PySide6.QtHttpServer",
    "PySide6.QtWebChannel",
    "PySide6.QtWebSockets",
    "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtSvg",
    "PySide6.QtSvgWidgets",
    "PySide6.QtDesigner",
    "PySide6.QtHelp",
    "PySide6.QtPrintSupport",
    "PySide6.QtRemoteObjects",
    "PySide6.QtScxml",
    "PySide6.QtStateMachine",
    "PySide6.QtTextToSpeech",
    "PySide6.QtVirtualKeyboard",
    "PySide6.QtXml",
    "PySide6.QtDBus",
    "tkinter",
    "unittest",
]


def generate_ico(ico_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    if str(SRC) not in sys.path:
        sys.path.insert(0, str(SRC))

    from PySide6.QtCore import QBuffer, QIODevice, Qt
    from PySide6.QtWidgets import QApplication
    from zapret_gui.theme import create_app_icon

    app = QApplication.instance() or QApplication([])
    _ = app
    icon = create_app_icon(True)
    base_pix = icon.pixmap(64, 64)

    sizes = [16, 32, 48, 64, 256]
    frames: list[tuple[int, bytes]] = []
    for s in sizes:
        pix = (
            base_pix.scaled(
                s,
                s,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            if s != 64
            else base_pix
        )
        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        pix.save(buf, "PNG")
        frames.append((s, bytes(buf.data())))

    ico_path.parent.mkdir(parents=True, exist_ok=True)
    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = bytearray()
    payload = bytearray()
    for s, png_bytes in frames:
        dim = 0 if s >= 256 else s
        entries.extend(
            struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_bytes), offset)
        )
        payload.extend(png_bytes)
        offset += len(png_bytes)

    ico_path.write_bytes(header + bytes(entries) + bytes(payload))


def write_readme(target_dir: Path) -> None:
    zapret_ver = get_local_version(str(VENDOR_ZAPRET_DIR))
    if not zapret_ver or zapret_ver.lower() == "unknown":
        zapret_ver = "2.0.0"

    tg_ver = "1.12.0"
    tg_ver_file = VENDOR_TG_PROXY_DIR / "version.txt"
    if tg_ver_file.is_file():
        raw_tg_ver = tg_ver_file.read_text(encoding="utf-8", errors="ignore").strip().lstrip("vV")
        if raw_tg_ver:
            tg_ver = raw_tg_ver

    title = f"Zapret Manager v{APP_VERSION} (Portable, Zapret {zapret_ver} + TG WS Proxy v{tg_ver})"
    readme_text = (
        f"{title}\n"
        f"{'=' * len(title)}\n\n"
        f"Zapret {zapret_ver} (папка zapret\\) и TG WS Proxy v{tg_ver} (папка tg-proxy\\) уже\n"
        "встроены внутрь — отдельно ничего скачивать не нужно. Оба компонента умеют\n"
        "автоматически проверять и скачивать обновления с официального GitHub Flowseal.\n\n"
        "Инструкция по запуску:\n"
        "1. Распакуйте весь архив целиком в папку без кириллицы и вне OneDrive\n"
        "   (например, C:\\ZapretManager). Не запускайте прямо из ZIP.\n"
        "   Если папка всё же в пути с кириллицей или внутри OneDrive, при установке\n"
        "   службы программа сама предложит безопасно перенести Zapret в\n"
        "   C:\\ProgramData\\Zapret2Manager\\zapret.\n"
        "2. Запустите ZapretManager.exe и подтвердите запрос UAC (права\n"
        "   администратора нужны для службы zapret и драйвера WinDivert).\n"
        "3. Для YouTube/Discord/сайтов: выберите стратегию или нажмите «Подобрать стратегию»,\n"
        "   затем «Установить / Переустановить службу». Для временного включения VPN есть «Пауза (VPN)».\n"
        "4. Для Telegram Desktop: откройте вкладку «TG WS Proxy», нажмите «Запустить»,\n"
        "   а затем «Открыть в Telegram (tg://proxy)» для подключения в 1 клик.\n"
        "5. Для VPN (VLESS, Hysteria2, WireGuard, AmneziaWG, OpenVPN + AdGuard DNS):\n"
        "   откройте вкладку «VPN». Ядро sing-box можно скачать с GitHub прямо в приложении.\n"
        "6. В настройках доступны 4 темы оформления и 3 языка (RU/EN/TT), а при проблемах —\n"
        "   «Диагностика и тесты» (DoH Cloudflare/AdGuard/Quad9/Google и сетевой журнал).\n"
    )
    (target_dir / "README.txt").write_text(readme_text, encoding="utf-8")


def bundle_zapret() -> None:
    required = (
        VENDOR_ZAPRET_DIR / "service.bat",
        VENDOR_ZAPRET_DIR / "bin" / "winws2.exe",
        VENDOR_ZAPRET_DIR / "lists" / "list-general.txt",
    )
    for req in required:
        if not req.is_file():
            raise FileNotFoundError(f"Bundled Zapret template incomplete: missing {req}")

    if BUNDLED_ZAPRET_DIR.exists():
        shutil.rmtree(BUNDLED_ZAPRET_DIR)
    shutil.copytree(VENDOR_ZAPRET_DIR, BUNDLED_ZAPRET_DIR)


def bundle_tg_proxy() -> None:
    exe = VENDOR_TG_PROXY_DIR / "TgWsProxy_windows.exe"
    if not exe.is_file():
        raise FileNotFoundError(f"Bundled TG WS Proxy missing: {exe}")
    if BUNDLED_TG_PROXY_DIR.exists():
        shutil.rmtree(BUNDLED_TG_PROXY_DIR)
    BUNDLED_TG_PROXY_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(exe, BUNDLED_TG_PROXY_DIR / "TgWsProxy_windows.exe")
    ver_file = VENDOR_TG_PROXY_DIR / "version.txt"
    if ver_file.is_file():
        shutil.copy2(ver_file, BUNDLED_TG_PROXY_DIR / "version.txt")


def bundle_vpn() -> None:
    sb = VENDOR_VPN_DIR / "sing-box.exe"
    if BUNDLED_VPN_DIR.exists():
        shutil.rmtree(BUNDLED_VPN_DIR)
    if sb.is_file():
        BUNDLED_VPN_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sb, BUNDLED_VPN_DIR / "sing-box.exe")


def prune_qt_bloat(app_dir: Path) -> tuple[int, int]:
    """Remove unused Qt6 DLLs, plugins, and non-RU/EN translations from PyInstaller output."""
    qt_dir = app_dir / "_internal" / "PySide6"
    if not qt_dir.is_dir():
        return 0, 0

    removed_count = 0
    freed_bytes = 0

    def _remove_file(p: Path) -> None:
        nonlocal removed_count, freed_bytes
        if p.is_file():
            freed_bytes += p.stat().st_size
            p.unlink()
            removed_count += 1

    def _remove_dir(d: Path) -> None:
        nonlocal removed_count, freed_bytes
        if d.is_dir():
            for child in d.rglob("*"):
                if child.is_file():
                    freed_bytes += child.stat().st_size
                    removed_count += 1
            shutil.rmtree(d)

    dll_patterns = (
        "opengl32sw.dll",
        "Qt6Quick*.dll",
        "Qt6Qml*.dll",
        "Qt6Pdf*.dll",
        "Qt6OpenGL*.dll",
        "Qt6Network*.dll",
        "Qt6Svg*.dll",
        "Qt6VirtualKeyboard*.dll",
    )
    for pat in dll_patterns:
        for dll in qt_dir.glob(pat):
            _remove_file(dll)

    plugins_dir = qt_dir / "plugins"
    if plugins_dir.is_dir():
        _remove_file(plugins_dir / "platforms" / "qdirect2d.dll")
        for img_name in ("qtiff.dll", "qjpeg.dll", "qwebp.dll", "qpdf.dll", "qsvg.dll"):
            _remove_file(plugins_dir / "imageformats" / img_name)
        for sub_dir in ("iconengines", "networkinformation", "tls", "platforminputcontexts"):
            _remove_dir(plugins_dir / sub_dir)

    translations_dir = qt_dir / "translations"
    if translations_dir.is_dir():
        for qm in translations_dir.glob("*.qm"):
            low_name = qm.name.lower()
            if not (low_name.endswith("_ru.qm") or low_name.endswith("_en.qm")):
                _remove_file(qm)

    print(f"Pruned Qt6 bloat: {removed_count} items ({freed_bytes / (1024 * 1024):.2f} MB)")
    return removed_count, freed_bytes


def verify_privacy(target_dir: Path) -> None:
    forbidden_names = {"app_config.json", "strategy_history.json", "config.json"}
    for path in target_dir.rglob("*"):
        if not path.is_file():
            continue
        low_name = path.name.lower()
        if low_name in forbidden_names or low_name.endswith(".log") or low_name.endswith(".lock"):
            raise RuntimeError(f"Privacy guard triggered: runtime file found at {path}")

    local_user = Path.home().name.strip().lower()
    lists_dir = target_dir / "zapret" / "lists"

    if len(local_user) >= 3:
        for path in target_dir.rglob("*"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(target_dir).parts
            if rel_parts and rel_parts[0].lower() == "_internal":
                continue
            if path.suffix.lower() not in {".txt", ".json", ".md"}:
                continue
            low = path.read_text(encoding="utf-8", errors="ignore").lower()
            if local_user in low:
                raise RuntimeError(f"Privacy guard triggered: found local username in {path}")

    for user_file, allowed in ALLOWED_TEMPLATE_LINES.items():
        fpath = lists_dir / user_file
        if not fpath.is_file():
            continue
        for raw in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
            entry = raw.strip()
            if not entry or entry.startswith("#"):
                continue
            if entry.lower() not in allowed:
                raise RuntimeError(
                    f"Privacy guard triggered: unexpected user entry '{entry}' in {fpath}"
                )

    print("PRIVACY SCAN CLEAN")


def dir_size_bytes(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def sync_app_dir(src_dir: Path, dst_dir: Path) -> tuple[bool, list[str]]:
    """Sync built app directory, skipping locked runtime exes (winws2/TgWsProxy)."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    skipped: list[str] = []

    internal_src = src_dir / "_internal"
    internal_dst = dst_dir / "_internal"
    if internal_src.is_dir():
        try:
            if internal_dst.exists():
                shutil.rmtree(internal_dst)
            shutil.copytree(internal_src, internal_dst)
        except PermissionError:
            return False, ["_internal"]

    for fname in ("ZapretManager.exe", "README.txt"):
        fsrc = src_dir / fname
        if fsrc.is_file():
            try:
                shutil.copy2(fsrc, dst_dir / fname)
            except PermissionError:
                return False, [fname]

    for subname in ("zapret", "tg-proxy", "vpn"):
        sub_src = src_dir / subname
        sub_dst = dst_dir / subname
        if not sub_src.is_dir():
            continue
        for item in sub_src.rglob("*"):
            rel = item.relative_to(sub_src)
            target = sub_dst / rel
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    shutil.copy2(item, target)
                except PermissionError:
                    skipped.append((Path(subname) / rel).as_posix())

    for stale_name in ("app_config.json", "strategy_history.json"):
        stale_path = dst_dir / stale_name
        if stale_path.exists():
            try:
                stale_path.unlink()
            except OSError:
                pass

    return True, skipped


def build() -> None:
    ico_path = ASSETS_DIR / "app_icon.ico"
    generate_ico(ico_path)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--uac-admin",
        "--name",
        "ZapretManager",
        "--distpath",
        str(STAGE_DIST_DIR),
        "--specpath",
        str(ROOT / "build"),
        "--icon",
        str(ico_path),
        "--paths",
        str(SRC),
    ]
    for mod in EXCLUDES:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(ROOT / "run_gui.pyw"))

    subprocess.run(cmd, cwd=str(ROOT), check=True)
    prune_qt_bloat(APP_DIR)

    for leaked_name in ("app_config.json", "strategy_history.json"):
        leaked_file = APP_DIR / leaked_name
        if leaked_file.exists():
            leaked_file.unlink()

    bundle_zapret()
    bundle_tg_proxy()
    bundle_vpn()
    write_readme(APP_DIR)
    verify_privacy(APP_DIR)

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    for old_zip in DIST_DIR.glob("ZapretManager-v*-portable.zip"):
        if old_zip != ZIP_PATH:
            old_zip.unlink()
    if ZIP_PATH.exists():
        ZIP_PATH.unlink()

    with zipfile.ZipFile(
        ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as zf:
        for file_path in sorted(APP_DIR.rglob("*")):
            if file_path.is_file():
                arcname = Path("ZapretManager") / file_path.relative_to(APP_DIR)
                zf.write(file_path, arcname.as_posix())

    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"ZIP integrity check failed on: {bad}")

    sha256_hex = hashlib.sha256(ZIP_PATH.read_bytes()).hexdigest()
    sha_lines = [f"{sha256_hex}  {ZIP_PATH.name}"]

    csc_path = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
    if csc_path.is_file():
        try:
            from installer.build_installer import build_installer

            setup_exe = build_installer(DIST_DIR / "ZapretManager-Setup.exe")
            setup_sha256 = hashlib.sha256(setup_exe.read_bytes()).hexdigest()
            sha_lines.append(f"{setup_sha256}  {setup_exe.name}")
            print(f"Built setup installer: {setup_exe} (SHA256: {setup_sha256})")
        except Exception as exc:
            print(f"Warning: failed to build online installer ZapretManager-Setup.exe: {exc}")
    else:
        print(f"Skipping online installer build (csc.exe not found at {csc_path})")

    SHA256_PATH.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    synced_final, skipped_files = sync_app_dir(APP_DIR, FINAL_APP_DIR)

    folder_mb = dir_size_bytes(APP_DIR) / (1024 * 1024)
    zip_mb = ZIP_PATH.stat().st_size / (1024 * 1024)
    print(f"Built staged dir: {APP_DIR} ({folder_mb:.2f} MB)")
    if synced_final:
        print(f"Synced app dir: {FINAL_APP_DIR}")
        if skipped_files:
            print(f"Skipped locked runtime files: {', '.join(skipped_files)}")
    else:
        print(f"Note: {FINAL_APP_DIR} is currently in use (running ZapretManager.exe); ZIP updated cleanly.")
    print(f"Built zip archive: {ZIP_PATH} ({zip_mb:.2f} MB)")
    print(f"SHA256 ({SHA256_PATH}): {sha256_hex}")
    print("ZIP testzip(): OK (None)")


if __name__ == "__main__":
    build()
