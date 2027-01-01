from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

import zapret_gui
from zapret_gui import config as cfg_mod
from zapret_gui import interface_text as it_mod
from zapret_gui import ui_main as ui_mod
from zapret_gui import vpn_page as vp_mod
from zapret_gui import watchdog as wd

_QAPP = QApplication.instance() or QApplication([])


def _make_fake_env(tmp_path: Path) -> tuple[Path, Path, Path]:
    zdir = tmp_path / "zapret"
    (zdir / "lists").mkdir(parents=True)
    (zdir / "bin").mkdir(parents=True)
    (zdir / "service.bat").write_text("", encoding="utf-8")
    (zdir / "bin" / "winws2.exe").write_bytes(b"MZ")

    tg_exe = tmp_path / "TgWsProxy_windows.exe"
    tg_exe.write_bytes(b"MZ")

    vpn_tmp = tmp_path / "vpn"
    vpn_tmp.mkdir(parents=True)
    return zdir, tg_exe, vpn_tmp


class TestUpdateCheckCacheConfig(unittest.TestCase):
    def test_should_run_update_check_ttl(self) -> None:
        now = 1_700_000_000.0
        self.assertEqual(cfg_mod.UPDATE_CHECK_TTL_SEC, 24 * 3600)
        self.assertTrue(cfg_mod.should_run_update_check(0.0, now=now))
        self.assertTrue(cfg_mod.should_run_update_check(-5.0, now=now))
        self.assertTrue(cfg_mod.should_run_update_check(float("nan"), now=now))
        self.assertTrue(cfg_mod.should_run_update_check("bad", now=now))  # type: ignore[arg-type]

        # Fresh (< 24h) -> skip
        self.assertFalse(cfg_mod.should_run_update_check(now - 3600.0, now=now))
        self.assertFalse(cfg_mod.should_run_update_check(now - (24 * 3600 - 1), now=now))

        # Exact boundary & stale (>= 24h) -> run
        self.assertTrue(cfg_mod.should_run_update_check(now - 24 * 3600, now=now))
        self.assertTrue(cfg_mod.should_run_update_check(now - 25 * 3600, now=now))

        # Custom TTL
        self.assertFalse(cfg_mod.should_run_update_check(now - 50.0, now=now, ttl=60.0))
        self.assertTrue(cfg_mod.should_run_update_check(now - 60.0, now=now, ttl=60.0))

    def test_app_config_roundtrip_and_safe_deserialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "app_config.json"
            zdir, _, _ = _make_fake_env(Path(tmp))

            cfg = cfg_mod.AppConfig(
                zapret_dir=str(zdir),
                last_app_update_check=1_700_000_111.5,
                last_zapret_update_check=1_700_000_222.0,
                last_tg_update_check=1_700_000_333.25,
            )
            cfg_mod.save_config(cfg, cfg_file)
            with mock.patch.object(cfg_mod, "detect_tg_proxy_exe", return_value=""):
                loaded = cfg_mod.load_config(cfg_file)

            self.assertAlmostEqual(loaded.last_app_update_check, 1_700_000_111.5)
            self.assertAlmostEqual(loaded.last_zapret_update_check, 1_700_000_222.0)
            self.assertAlmostEqual(loaded.last_tg_update_check, 1_700_000_333.25)

            # Corrupt / negative / bool values fall back safely to 0.0
            raw = {
                "zapret_dir": str(zdir),
                "last_app_update_check": "not-a-number",
                "last_zapret_update_check": -100,
                "last_tg_update_check": True,
            }
            cfg_file.write_text(json.dumps(raw), encoding="utf-8")
            with mock.patch.object(cfg_mod, "detect_tg_proxy_exe", return_value=""):
                sanitized = cfg_mod.load_config(cfg_file)

            self.assertEqual(sanitized.last_app_update_check, 0.0)
            self.assertEqual(sanitized.last_zapret_update_check, 0.0)
            self.assertEqual(sanitized.last_tg_update_check, 0.0)


class TestUiPerfCacheAndLeakTest(unittest.TestCase):
    def _create_window(
        self,
        tmp_path: Path,
        **cfg_overrides: object,
    ) -> tuple[ui_mod.MainWindow, Path, Path, list[mock._patch]]:
        _ = _QAPP
        zdir, tg_exe, vpn_tmp = _make_fake_env(tmp_path)
        cfg_kwargs: dict[str, object] = {
            "zapret_dir": str(zdir),
            "tg_proxy_exe": str(tg_exe),
            "auto_check_updates": False,
            "live_metrics_enabled": False,
        }
        cfg_kwargs.update(cfg_overrides)
        fake_cfg = cfg_mod.AppConfig(**cfg_kwargs)  # type: ignore[arg-type]

        patches = [
            mock.patch.object(ui_mod, "load_config", return_value=fake_cfg),
            mock.patch.object(ui_mod, "save_config", return_value=None),
            mock.patch.object(ui_mod.MainWindow, "refresh_all", return_value=None),
            mock.patch.object(wd, "detect_active_network", return_value="Wi-Fi: Home"),
            mock.patch.object(vp_mod, "DATA", vpn_tmp),
            mock.patch.object(vp_mod, "STORE", vpn_tmp / "profiles.json"),
            mock.patch.object(vp_mod.vpn_killswitch, "disable_killswitch", return_value=(True, "ok")),
        ]
        for p in patches:
            p.start()
        win = ui_mod.MainWindow()
        return win, zdir, tg_exe, patches

    def _cleanup_window(self, win: ui_mod.MainWindow, patches: list[mock._patch]) -> None:
        try:
            win._timer.stop()
            win._pulse_timer.stop()
            win.close()
            win.deleteLater()
        finally:
            for p in reversed(patches):
                p.stop()

    def test_silent_update_checks_respect_24h_cache_while_manual_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = time.time()
            fresh_ts = now - 600.0
            stale_ts = now - (25 * 3600.0)
            win, _, _, patches = self._create_window(
                Path(tmp),
                last_app_update_check=fresh_ts,
                last_zapret_update_check=fresh_ts,
                last_tg_update_check=fresh_ts,
            )
            try:
                with (
                    mock.patch.object(win, "_run_async") as mock_async,
                    mock.patch.object(ui_mod, "save_config") as mock_save,
                ):
                    # Fresh timestamps -> all 3 silent checks skipped
                    win._auto_check_app_updates_silent()
                    win._auto_check_updates_silent()
                    win._auto_check_tg_updates_silent()
                    self.assertEqual(mock_async.call_count, 0)
                    self.assertEqual(mock_save.call_count, 0)

                    # Manual update buttons ALWAYS run even when timestamps are fresh
                    win._on_check_app_github()
                    win._on_check_github()
                    win._on_tg_check_updates()
                    self.assertEqual(mock_async.call_count, 3)

                    mock_async.reset_mock()
                    mock_save.reset_mock()

                    # Stale timestamps -> all 3 silent checks run and persist new timestamps
                    win.cfg.last_app_update_check = stale_ts
                    win.cfg.last_zapret_update_check = stale_ts
                    win.cfg.last_tg_update_check = stale_ts

                    win._auto_check_app_updates_silent()
                    win._auto_check_updates_silent()
                    win._auto_check_tg_updates_silent()

                    self.assertEqual(mock_async.call_count, 3)
                    self.assertEqual(mock_save.call_count, 3)
                    self.assertGreater(win.cfg.last_app_update_check, fresh_ts)
                    self.assertGreater(win.cfg.last_zapret_update_check, fresh_ts)
                    self.assertGreater(win.cfg.last_tg_update_check, fresh_ts)
            finally:
                self._cleanup_window(win, patches)

    def test_quiet_tray_pulse_and_timer_tick(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            win, _, _, patches = self._create_window(
                Path(tmp),
                live_metrics_enabled=True,
                watchdog_enabled=True,
                network_profiles_enabled=False,
            )
            try:
                # Hidden window -> _on_auto_pulse_tick skips network probe
                with (
                    mock.patch.object(win, "isVisible", return_value=False),
                    mock.patch.object(win, "_on_run_pulse_probe") as mock_probe,
                ):
                    win._on_auto_pulse_tick()
                    self.assertEqual(mock_probe.call_count, 0)

                # Visible window -> _on_auto_pulse_tick triggers probe
                with (
                    mock.patch.object(win, "isVisible", return_value=True),
                    mock.patch.object(win, "_on_run_pulse_probe") as mock_probe,
                ):
                    win._on_auto_pulse_tick()
                    mock_probe.assert_called_once_with(manual=False)

                # show() starts _pulse_timer, hide() stops _pulse_timer
                win.show()
                _QAPP.processEvents()
                self.assertTrue(win._pulse_timer.isActive())
                win.hide()
                _QAPP.processEvents()
                self.assertFalse(win._pulse_timer.isActive())

                # _on_timer_tick when hidden: idle if watchdog & network_profiles are off
                win.cfg.watchdog_enabled = False
                win.cfg.network_profiles_enabled = False
                win._bg_tick_counter = 0
                with (
                    mock.patch.object(win, "isVisible", return_value=False),
                    mock.patch.object(win, "refresh_status_only") as mock_refresh,
                ):
                    for _ in range(5):
                        win._on_timer_tick()
                    self.assertEqual(mock_refresh.call_count, 0)

                # When watchdog is enabled while hidden, runs only every 3rd tick (24s)
                win.cfg.watchdog_enabled = True
                win._bg_tick_counter = 0
                with (
                    mock.patch.object(win, "isVisible", return_value=False),
                    mock.patch.object(win, "refresh_status_only") as mock_refresh,
                ):
                    win._on_timer_tick()
                    win._on_timer_tick()
                    self.assertEqual(mock_refresh.call_count, 0)
                    win._on_timer_tick()
                    self.assertEqual(mock_refresh.call_count, 1)
            finally:
                self._cleanup_window(win, patches)

    def test_vpn_leak_test_button_wired_and_translations(self) -> None:
        self.assertIn("Тест утечек VPN (IP / DNS / IPv6)", it_mod.ENGLISH)
        self.assertIn("Тест утечек VPN (IP / DNS / IPv6)", it_mod.TATAR)

        with tempfile.TemporaryDirectory() as tmp:
            win, _, _, patches = self._create_window(Path(tmp))
            try:
                self.assertTrue(hasattr(win, "btn_vpn_leak_test"))
                self.assertEqual(win.btn_vpn_leak_test.text(), "Тест утечек VPN (IP / DNS / IPv6)")

                fake_result = SimpleNamespace(
                    ipv4="185.10.20.30",
                    ipv6="",
                    country="NL",
                    isp="Example VPN",
                    dns_servers=["1.1.1.1"],
                    ipv6_leaked=False,
                    dns_leaked=False,
                    summary="Утечек не обнаружено (IP: 185.10.20.30, NL)",
                    details=["IPv4: 185.10.20.30 (NL, Example VPN)", "DNS: 1.1.1.1 (безопасный)"],
                    ok=True,
                    error="",
                )
                fake_mod = types.ModuleType("zapret_gui.leak_test")
                fake_mod.run_vpn_leak_test = mock.Mock(return_value=fake_result)  # type: ignore[attr-defined]

                captured: dict[str, object] = {}

                def _fake_run_async(fn, on_done, *args, **kwargs):
                    captured["busy_btn"] = kwargs.get("busy_btn")
                    res = fn(*args)
                    on_done(res)

                with (
                    mock.patch.dict(sys.modules, {"zapret_gui.leak_test": fake_mod}),
                    mock.patch.object(zapret_gui, "leak_test", fake_mod, create=True),
                    mock.patch.object(win, "_run_async", side_effect=_fake_run_async),
                    mock.patch.object(win, "show_toast") as mock_toast,
                ):
                    win.btn_vpn_leak_test.click()

                self.assertIs(captured.get("busy_btn"), win.btn_vpn_leak_test)
                fake_mod.run_vpn_leak_test.assert_called_once_with()
                self.assertGreaterEqual(win.diag_table.rowCount(), 3)
                self.assertEqual(win.diag_table.item(0, 0).text(), "Тест утечек VPN")
                self.assertIn("185.10.20.30", win.diag_table.item(0, 2).text())
                mock_toast.assert_called_once()
                self.assertEqual(mock_toast.call_args[0][1], "ok")
            finally:
                self._cleanup_window(win, patches)


if __name__ == "__main__":
    unittest.main()
