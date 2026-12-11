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

ASSETS_DIR = ROOT / "assets"
VENDOR_ZAPRET_DIR = ROOT / "vendor" / "zapret-2.0.0"
VENDOR_TG_PROXY_DIR = ROOT / "vendor" / "tg-proxy"
DIST_DIR = ROOT / "dist"
STAGE_DIST_DIR = ROOT / "build" / "dist_stage"
APP_DIR = STAGE_DIST_DIR / "ZapretManager"
FINAL_APP_DIR = DIST_DIR / "ZapretManager"
BUNDLED_ZAPRET_DIR = APP_DIR / "zapret"
BUNDLED_TG_PROXY_DIR = APP_DIR / "tg-proxy"
ZIP_PATH = DIST_DIR / f"ZapretManager-v{APP_VERSION}-portable.zip"
SHA256_PATH = DIST_DIR / "SHA256SUMS.txt"
LEGACY_ZIPS = (
    DIST_DIR / "ZapretManager-v2.0-portable.zip",
    DIST_DIR / "ZapretManager-v1.0.0-portable.zip",
    DIST_DIR / "ZapretManager-v1.1.0-portable.zip",
    DIST_DIR / "ZapretManager-v1.2.0-portable.zip",
    DIST_DIR / "ZapretManager-v1.3.0-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.0-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.1-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.2-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.3-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.4-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.5-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.6-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.7-portable.zip",
    DIST_DIR / "ZapretManager-v2.0.8-portable.zip",
)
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
    title = f"Zapret Manager v{APP_VERSION} (Portable, Zapret 2.0.0 + TG WS Proxy v1.12.0)"
    readme_text = (
        f"{title}\n"
        f"{'=' * len(title)}\n\n"
        "Zapret 2.0.0 (папка zapret\\) и TG WS Proxy v1.12.0 (папка tg-proxy\\) уже\n"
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
        "5. При проблемах откройте «Диагностика и тесты»: там есть настройка DoH в 1 клик,\n"
        "   проверка конфликтов и кнопка «Скопировать отчёт».\n"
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
    shutil.copytree(VENDOR_TG_PROXY_DIR, BUNDLED_TG_PROXY_DIR)


def verify_privacy(target_dir: Path) -> None:
    local_user = Path.home().name.strip().lower()
    lists_dir = target_dir / "zapret" / "lists"

    scan_targets = list(lists_dir.glob("*.txt"))
    readme = target_dir / "README.txt"
    if readme.is_file():
        scan_targets.append(readme)

    if len(local_user) >= 3:
        for path in scan_targets:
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

    for subname in ("zapret", "tg-proxy"):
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
        "--icon",
        str(ico_path),
        "--paths",
        str(SRC),
    ]
    for mod in EXCLUDES:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(ROOT / "run_gui.pyw"))

    subprocess.run(cmd, cwd=str(ROOT), check=True)

    for leaked_name in ("app_config.json", "strategy_history.json"):
        leaked_file = APP_DIR / leaked_name
        if leaked_file.exists():
            leaked_file.unlink()

    bundle_zapret()
    bundle_tg_proxy()
    write_readme(APP_DIR)
    verify_privacy(APP_DIR)

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    for old_zip in LEGACY_ZIPS:
        if old_zip.exists() and old_zip != ZIP_PATH:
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
    SHA256_PATH.write_text(f"{sha256_hex}  {ZIP_PATH.name}\n", encoding="utf-8")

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
