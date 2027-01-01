from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from zapret_gui import backup_zip as bz
from zapret_gui import config as cfg_mod
from zapret_gui import interface_text as it_mod
from zapret_gui import ui_main as ui_mod
from zapret_gui import vpn_page as vp_mod

_QAPP = QApplication.instance() or QApplication([])


def _make_fake_env(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    zdir = tmp_path / "zapret"
    (zdir / "lists").mkdir(parents=True)
    (zdir / "bin").mkdir(parents=True)
    (zdir / "service.bat").write_text("", encoding="utf-8")
    (zdir / "bin" / "winws2.exe").write_bytes(b"MZ")

    for fname, content in (
        ("list-general-user.txt", "example.com\n"),
        ("list-exclude-user.txt", "localhost\n"),
        ("ipset-exclude-user.txt", "127.0.0.1\n"),
    ):
        (zdir / "lists" / fname).write_text(content, encoding="utf-8")

    cfg_path = tmp_path / "app_config.json"
    vpn_dir = tmp_path / "vpn"
    vpn_dir.mkdir(parents=True)
    vpn_profiles = vpn_dir / "profiles.json"
    vpn_profiles.write_text(
        json.dumps([{"name": "test-node", "kind": "vless", "uuid": "secret-uuid"}]),
        encoding="utf-8",
    )
    return zdir, cfg_path, vpn_dir, vpn_profiles


class TestBackupZip(unittest.TestCase):
    def test_sanitize_app_config_dict(self) -> None:
        raw = {
            "theme": "oled",
            "tg_proxy_exe": r"C:\Users\Alice\AppData\Local\TgWsProxy_windows.exe",
            "api_token": "tok_123",
            "secret_value": "shhh",
            "db_password": "pw",
            "auth_header": "Bearer xyz",
            "session_cookie": "abc=1",
            "sub_url": "https://example.com/sub",
            "subscription_list": ["https://example.com/a"],
            "zapret_dir": r"C:\Users\Alice\Downloads\zapret",
            "nested": {
                "private_key": "deadbeef",
                "safe_flag": True,
            },
        }
        cleaned = bz.sanitize_app_config_dict(raw)
        self.assertEqual(cleaned["theme"], "oled")
        self.assertEqual(cleaned["tg_proxy_exe"], "")
        self.assertNotIn("api_token", cleaned)
        self.assertNotIn("secret_value", cleaned)
        self.assertNotIn("db_password", cleaned)
        self.assertNotIn("auth_header", cleaned)
        self.assertNotIn("session_cookie", cleaned)
        self.assertNotIn("sub_url", cleaned)
        self.assertNotIn("subscription_list", cleaned)
        self.assertNotIn("private_key", cleaned["nested"])
        self.assertTrue(cleaned["nested"]["safe_flag"])
        self.assertIn("%USERPROFILE%", cleaned["zapret_dir"])
        self.assertNotIn("Alice", cleaned["zapret_dir"])

    def test_export_strip_secrets_true_omits_vpn_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            zdir, cfg_path, _, vpn_profiles = _make_fake_env(tmp_path)
            cfg_path.write_text(
                json.dumps(
                    {
                        "theme": "indigo",
                        "tg_proxy_exe": r"C:\Users\Bob\Apps\TgWsProxy_windows.exe",
                        "api_token": "super-secret",
                        "sub_url": "https://sub.example/1",
                        "zapret_dir": str(zdir),
                    }
                ),
                encoding="utf-8",
            )
            dest = tmp_path / "share.zip"
            ok, msg = bz.export_backup_zip(
                dest,
                app_config_path=cfg_path,
                zapret_dir=str(zdir),
                vpn_profiles_path=vpn_profiles,
                strip_secrets=True,
            )
            self.assertTrue(ok, msg)
            self.assertTrue(dest.is_file())

            with zipfile.ZipFile(dest, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("manifest.json", names)
                self.assertIn("app_config.json", names)
                self.assertIn("lists/list-general-user.txt", names)
                self.assertNotIn("vpn/profiles.json", names)

                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(manifest["app"], "ZapretManager")
                self.assertTrue(manifest["strip_secrets"])
                self.assertFalse(manifest["vpn_included"])

                exported_cfg = json.loads(zf.read("app_config.json").decode("utf-8"))
                self.assertEqual(exported_cfg["theme"], "indigo")
                self.assertEqual(exported_cfg["tg_proxy_exe"], "")
                self.assertNotIn("api_token", exported_cfg)
                self.assertNotIn("sub_url", exported_cfg)

    def test_export_strip_secrets_false_includes_vpn_and_lists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            zdir, cfg_path, _, vpn_profiles = _make_fake_env(tmp_path)
            cfg_path.write_text(
                json.dumps({"theme": "plum", "api_token": "keep-me"}),
                encoding="utf-8",
            )
            dest = tmp_path / "full.zip"
            ok, msg = bz.export_backup_zip(
                dest,
                app_config_path=cfg_path,
                zapret_dir=str(zdir),
                vpn_profiles_path=vpn_profiles,
                strip_secrets=False,
            )
            self.assertTrue(ok, msg)

            with zipfile.ZipFile(dest, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("vpn/profiles.json", names)
                self.assertIn("lists/list-general-user.txt", names)
                self.assertIn("lists/list-exclude-user.txt", names)
                self.assertIn("lists/ipset-exclude-user.txt", names)

                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertFalse(manifest["strip_secrets"])
                self.assertTrue(manifest["vpn_included"])

                exported_cfg = json.loads(zf.read("app_config.json").decode("utf-8"))
                self.assertEqual(exported_cfg["api_token"], "keep-me")

    def test_roundtrip_import_restores_config_and_lists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_zdir, src_cfg, _, src_vpn = _make_fake_env(tmp_path / "src")
            src_cfg.write_text(
                json.dumps({"theme": "oled", "language": "en"}),
                encoding="utf-8",
            )
            archive = tmp_path / "backup.zip"
            ok, _ = bz.export_backup_zip(
                archive,
                app_config_path=src_cfg,
                zapret_dir=str(src_zdir),
                vpn_profiles_path=src_vpn,
                strip_secrets=False,
            )
            self.assertTrue(ok)

            dst_zdir = tmp_path / "dst" / "zapret"
            (dst_zdir / "lists").mkdir(parents=True)
            dst_cfg = tmp_path / "dst" / "app_config.json"
            dst_vpn = tmp_path / "dst" / "vpn" / "profiles.json"

            ok_imp, msg_imp = bz.import_backup_zip(
                archive,
                app_config_path=dst_cfg,
                zapret_dir=str(dst_zdir),
                vpn_profiles_path=dst_vpn,
            )
            self.assertTrue(ok_imp, msg_imp)
            self.assertIn("Восстановлено", msg_imp)
            self.assertEqual(
                json.loads(dst_cfg.read_text(encoding="utf-8"))["theme"], "oled"
            )
            self.assertEqual(
                (dst_zdir / "lists" / "list-general-user.txt").read_text(encoding="utf-8"),
                "example.com\n",
            )
            self.assertTrue(dst_vpn.is_file())

    def test_import_rejects_zip_slip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for bad_name in ("../../evil.txt", "/etc/passwd", r"C:\evil.txt"):
                archive = tmp_path / f"bad_{abs(hash(bad_name))}.zip"
                with zipfile.ZipFile(archive, "w") as zf:
                    zf.writestr("manifest.json", json.dumps({"app": "ZapretManager"}))
                    zf.writestr(bad_name, "pwned")
                ok, msg = bz.import_backup_zip(
                    archive,
                    app_config_path=tmp_path / "app_config.json",
                    zapret_dir=str(tmp_path / "zapret"),
                )
                self.assertFalse(ok)
                self.assertIn("небезопасный путь", msg)

    def test_import_rejects_oversized_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "bomb.zip"
            big_payload = b"A" * (bz.MAX_BACKUP_UNCOMPRESSED_BYTES + 1024)
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("manifest.json", json.dumps({"app": "ZapretManager"}))
                zf.writestr("lists/list-general-user.txt", big_payload)
            ok, msg = bz.import_backup_zip(
                archive,
                app_config_path=tmp_path / "app_config.json",
                zapret_dir=str(tmp_path / "zapret"),
            )
            self.assertFalse(ok)
            self.assertIn("10 МБ", msg)

    def test_import_rejects_missing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "no_manifest.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("app_config.json", "{}")
            ok, msg = bz.import_backup_zip(archive, app_config_path=tmp_path / "cfg.json")
            self.assertFalse(ok)
            self.assertIn("manifest.json", msg)


class TestBackupUiButtons(unittest.TestCase):
    def test_main_window_has_backup_buttons_and_translations(self) -> None:
        self.assertIn("Экспорт бэкапа (.zip)", it_mod.ENGLISH)
        self.assertIn("Импорт бэкапа (.zip)", it_mod.ENGLISH)
        self.assertIn("Экспорт бэкапа (.zip)", it_mod.TATAR)
        self.assertIn("Импорт бэкапа (.zip)", it_mod.TATAR)

        with tempfile.TemporaryDirectory() as tmp:
            zdir, _, vpn_dir, _ = _make_fake_env(Path(tmp))
            tg_exe = Path(tmp) / "TgWsProxy_windows.exe"
            tg_exe.write_bytes(b"MZ")
            cfg = cfg_mod.AppConfig(
                zapret_dir=str(zdir),
                tg_proxy_exe=str(tg_exe),
                auto_check_updates=False,
                live_metrics_enabled=False,
            )
            patches = [
                mock.patch.object(ui_mod, "load_config", return_value=cfg),
                mock.patch.object(ui_mod, "save_config", return_value=None),
                mock.patch.object(ui_mod.MainWindow, "refresh_all", return_value=None),
                mock.patch.object(vp_mod, "DATA", vpn_dir),
                mock.patch.object(vp_mod, "STORE", vpn_dir / "profiles.json"),
                mock.patch.object(
                    vp_mod.vpn_killswitch,
                    "disable_killswitch",
                    return_value=(True, "ok"),
                ),
            ]
            for p in patches:
                p.start()
            try:
                win = ui_mod.MainWindow()
                try:
                    self.assertTrue(hasattr(win, "btn_export_backup"))
                    self.assertTrue(hasattr(win, "btn_import_backup"))
                    self.assertEqual(win.btn_export_backup.text(), "Экспорт бэкапа (.zip)")
                    self.assertEqual(win.btn_import_backup.text(), "Импорт бэкапа (.zip)")
                finally:
                    win._timer.stop()
                    win._pulse_timer.stop()
                    win.close()
                    win.deleteLater()
            finally:
                for p in reversed(patches):
                    p.stop()


if __name__ == "__main__":
    unittest.main()
