from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from zapret_gui import backend as bk
from zapret_gui import config as cfg_mod
from zapret_gui import ui_main as ui_mod
from zapret_gui import vpn_page as vp_mod
from zapret_gui import watchdog as wd

_QAPP = QApplication.instance() or QApplication([])
ZDIR = str(ROOT / "vendor" / "zapret-2.0.0")


class TestConfigAutomationFields(unittest.TestCase):
    def test_roundtrip_and_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "app_config.json"
            raw = {
                "zapret_dir": ZDIR,
                "watchdog_enabled": True,
                "network_profiles_enabled": True,
                "network_strategies": {
                    "Wi-Fi: Home": "general (ALT11).bat",
                    "Wi-Fi: BadTraversal": r"..\evil.bat",
                    "Wi-Fi: BadPath": "/etc/passwd",
                    "Wi-Fi: BadExt": "script.ps1",
                    "": "general.bat",
                },
            }
            cfg_file.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")
            with mock.patch.object(cfg_mod, "detect_tg_proxy_exe", return_value=""):
                loaded = cfg_mod.load_config(cfg_file)
            self.assertTrue(loaded.watchdog_enabled)
            self.assertTrue(loaded.network_profiles_enabled)
            self.assertEqual(loaded.network_strategies, {"Wi-Fi: Home": "general (ALT11).bat"})

            cfg_mod.save_config(loaded, cfg_file)
            reloaded = cfg_mod.load_config(cfg_file)
            self.assertEqual(reloaded.network_strategies, {"Wi-Fi: Home": "general (ALT11).bat"})


class TestWatchdogAndNetworkDetection(unittest.TestCase):
    def test_detect_active_network_en_ru_lan_offline(self) -> None:
        en_proc = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=(
                "    State                  : connected\n"
                "    SSID                   : Cosmobaza\n"
                "    AP BSSID               : 50:4f:3b:00:77:77\n"
            ),
            stderr="",
        )
        with mock.patch.object(wd.subprocess, "run", return_value=en_proc):
            self.assertEqual(wd.detect_active_network(), "Wi-Fi: Cosmobaza")

        ru_proc = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=(
                "    Состояние              : подключено\n"
                "    SSID                   : Office5G\n"
                "    BSSID                  : 11:22:33:44:55:66\n"
            ),
            stderr="",
        )
        with mock.patch.object(wd.subprocess, "run", return_value=ru_proc):
            self.assertEqual(wd.detect_active_network(), "Wi-Fi: Office5G")

        disc_proc = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="    State : disconnected\n", stderr=""
        )
        with (
            mock.patch.object(wd.subprocess, "run", return_value=disc_proc),
            mock.patch.object(
                wd.tg_lan,
                "get_local_lan_entries",
                return_value=[("192.168.31.248", "Ethernet")],
            ),
        ):
            self.assertEqual(wd.detect_active_network(), "Ethernet (192.168.31.0/24)")

        with (
            mock.patch.object(wd.subprocess, "run", return_value=disc_proc),
            mock.patch.object(wd.tg_lan, "get_local_lan_entries", return_value=[]),
        ):
            self.assertIsNone(wd.detect_active_network())

    def test_pick_next_fallback_strategy(self) -> None:
        now = int(time.time())
        history = [
            {"ts": now, "bat_name": "general.bat", "ok_count": 10, "total_count": 10, "avg_ms": 120},
            {"ts": now, "bat_name": "general (ALT11).bat", "ok_count": 9, "total_count": 10, "avg_ms": 150},
            {"ts": now, "bat_name": "weak.bat", "ok_count": 2, "total_count": 10, "avg_ms": 300},
            {"ts": now, "bat_name": "missing.bat", "ok_count": 10, "total_count": 10, "avg_ms": 100},
        ]
        avail = ["general.bat", "general (ALT11).bat", "weak.bat"]
        self.assertEqual(
            wd.pick_next_fallback_strategy(history, avail, "general.bat"),
            "general (ALT11).bat",
        )
        self.assertIsNone(
            wd.pick_next_fallback_strategy(history, ["general.bat", "weak.bat"], "general.bat")
        )

    def test_watchdog_monitor_state_machine(self) -> None:
        t = [100.0]
        mon = wd.WatchdogMonitor(cooldown_sec=300.0, clock=lambda: t[0])

        # First observation marks running services (no alert)
        self.assertEqual(mon.observe_services(True, True, True), [])

        # Intentional stop of Zapret produces no alert
        mon.mark_intentional_stop("zapret", suppress_sec=15.0)
        self.assertEqual(mon.observe_services(False, True, True), [])

        # Zapret is restarted intentionally, suppression expires, then crashes unexpectedly -> alert
        mon.mark_intentional_start("zapret", suppress_sec=15.0)
        t[0] += 20.0
        mon.observe_services(True, True, True)
        evs = mon.observe_services(False, True, True)
        self.assertEqual([e.kind for e in evs], ["zapret_down"])

        # Cooldown suppresses repeated zapret_down alert
        t[0] += 30.0
        mon.observe_services(True, True, True)
        self.assertEqual(mon.observe_services(False, True, True), [])

        # Global suppression window prevents tg_down alert
        mon.suppress_for(20.0)
        self.assertEqual(mon.observe_services(False, False, True), [])

        # After cooldown/suppression, TG crash alerts
        t[0] += 25.0
        mon.observe_services(False, True, True)
        evs_tg = mon.observe_services(False, False, True)
        self.assertEqual([e.kind for e in evs_tg], ["tg_down"])

        # VPN transitioning must not alert
        self.assertEqual(mon.observe_services(False, False, False, vpn_transitioning=True), [])

        # Pulse checks: CF down -> general outage, no DPI alert
        t[0] += 400.0
        self.assertIsNone(
            mon.observe_pulse(yt_ok=False, dc_ok=False, cf_ok=False, zapret_running=True)
        )
        # Single YT failure with DC & CF ok -> wait for 2nd streak
        self.assertIsNone(
            mon.observe_pulse(yt_ok=False, dc_ok=True, cf_ok=True, zapret_running=True)
        )
        # Second YT failure -> alert with next_strategy
        ev_dpi = mon.observe_pulse(
            yt_ok=False,
            dc_ok=True,
            cf_ok=True,
            zapret_running=True,
            next_strategy="general (ALT11).bat",
        )
        self.assertIsNotNone(ev_dpi)
        assert ev_dpi is not None
        self.assertEqual(ev_dpi.kind, "dpi_degraded")
        self.assertEqual(ev_dpi.next_strategy, "general (ALT11).bat")

        # YT+DC both down with CF ok triggers immediately after cooldown
        t[0] += 400.0
        ev_both = mon.observe_pulse(yt_ok=False, dc_ok=False, cf_ok=True, zapret_running=True)
        self.assertIsNotNone(ev_both)

    def test_network_profile_tracker(self) -> None:
        tracker = wd.NetworkProfileTracker()
        bindings = {"Wi-Fi: Home": "general (ALT11).bat", "Wi-Fi: Missing": "nope.bat"}
        avail = ["general.bat", "general (ALT11).bat"]

        # Not running -> skip
        self.assertIsNone(tracker.evaluate("Wi-Fi: Home", bindings, avail, "general.bat", False))
        # Missing strategy file -> skip
        self.assertIsNone(tracker.evaluate("Wi-Fi: Missing", bindings, avail, "general.bat", True))
        # Running on different strategy -> switch
        self.assertEqual(
            tracker.evaluate("Wi-Fi: Home", bindings, avail, "general.bat", True),
            ("Wi-Fi: Home", "general (ALT11).bat"),
        )
        # Duplicate re-evaluation for same target -> skip
        self.assertIsNone(tracker.evaluate("Wi-Fi: Home", bindings, avail, "general.bat", True))
        # Already matching -> skip
        self.assertIsNone(
            tracker.evaluate("Wi-Fi: Home", bindings, avail, "general (ALT11).bat", True)
        )


class TestTrayAndWatchdogUI(unittest.TestCase):
    def test_tray_vpn_nodes_settings_and_watchdog_banner(self) -> None:
        _ = _QAPP
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            zdir = tdir / "zapret"
            (zdir / "lists").mkdir(parents=True)
            (zdir / "bin").mkdir(parents=True)
            (zdir / "service.bat").write_text("", encoding="utf-8")
            (zdir / "bin" / "winws2.exe").write_bytes(b"MZ")
            vpn_tmp = tdir / "vpn"
            vpn_tmp.mkdir(parents=True)

            fake_cfg = cfg_mod.AppConfig(
                zapret_dir=str(zdir),
                auto_check_updates=False,
                live_metrics_enabled=False,
                tg_proxy_exe="",
            )
            with (
                mock.patch.object(ui_mod, "load_config", return_value=fake_cfg),
                mock.patch.object(ui_mod, "save_config", return_value=None),
                mock.patch.object(ui_mod.MainWindow, "refresh_all", return_value=None),
                mock.patch.object(wd, "detect_active_network", return_value="Wi-Fi: Home"),
                mock.patch.object(vp_mod, "DATA", vpn_tmp),
                mock.patch.object(vp_mod, "STORE", vpn_tmp / "profiles.json"),
                mock.patch.object(vp_mod.vpn_killswitch, "disable_killswitch", return_value=(True, "ok")),
            ):
                win = ui_mod.MainWindow()
                try:
                    vp = win.vpn_page
                    vp.profiles = [
                        {"id": f"n{i}", "name": f"Node {i}", "kind": "vless", "node": {}}
                        for i in range(6)
                    ]
                    vp.list.clear()
                    vp.list.addItems([p["name"] for p in vp.profiles])
                    vp.list.setCurrentIndex(0)
                    vp._latency_map = {"n0": 180, "n3": 45, "n5": 90}
                    vp.rebuild_profiles()

                    # Quick switch orders fastest measured nodes first, capped at 5
                    nodes = vp.get_quick_switch_nodes(5)
                    self.assertEqual(len(nodes), 5)
                    self.assertEqual([n["name"] for n in nodes[:3]], ["Node 3", "Node 5", "Node 0"])

                    # Tray menu populated with VPN toggle, nodes submenu, TG toggle, tooltip
                    self.assertTrue(hasattr(win, "act_tray_vpn_toggle"))
                    self.assertTrue(hasattr(win, "menu_tray_vpn_nodes"))
                    self.assertTrue(hasattr(win, "act_tray_tg_toggle"))
                    self.assertTrue(hasattr(win, "act_tray_next_strategy"))
                    actions = win.menu_tray_vpn_nodes.actions()
                    self.assertEqual(len(actions), 5)
                    self.assertIn("Node 3 (45 ms)", actions[0].text())
                    tip = win.tray.toolTip()
                    self.assertIn("Zapret:", tip)
                    self.assertIn("VPN:", tip)
                    self.assertIn("TG:", tip)

                    # select_and_switch_node updates selection without launching real binary
                    with mock.patch.object(vp, "toggle") as m_toggle:
                        vp.select_and_switch_node(3)
                    self.assertEqual(vp.list.currentIndex(), 3)
                    m_toggle.assert_called_once()

                    # Settings 2.0 automation controls & binding
                    win._current_network = "Wi-Fi: Home"
                    win._last_active_strategy = "general"
                    win.combo_strategy.clear()
                    win.combo_strategy.addItems(["general.bat", "general (ALT11).bat"])
                    win.combo_strategy.setCurrentText("general (ALT11).bat")
                    win.btn_bind_network.click()
                    self.assertEqual(
                        win.cfg.network_strategies.get("Wi-Fi: Home"),
                        "general (ALT11).bat",
                    )
                    win.btn_clear_net_bindings.click()
                    self.assertEqual(win.cfg.network_strategies, {})

                    # Watchdog banner reacts to all event kinds and dismisses cleanly
                    for kind, expected_primary, next_s, expect_sec in (
                        ("zapret_down", "Перезапустить Zapret", "", False),
                        ("tg_down", "Запустить TG Proxy", "", False),
                        ("vpn_down", "Переподключить VPN", "", False),
                        ("dpi_degraded", "Перезапустить Zapret", "general (ALT11).bat", True),
                    ):
                        win._handle_watchdog_event(
                            wd.WatchdogEvent(kind=kind, title="Test", message="Body", next_strategy=next_s)
                        )
                        self.assertFalse(win.watchdog_banner.isHidden())
                        self.assertEqual(win.btn_watchdog_primary.text(), expected_primary)
                        self.assertEqual(not win.btn_watchdog_secondary.isHidden(), expect_sec)
                    win.btn_watchdog_dismiss.click()
                    self.assertTrue(win.watchdog_banner.isHidden())
                finally:
                    win._timer.stop()
                    win._pulse_timer.stop()
                    if getattr(win, "tray", None) is not None:
                        win.tray.hide()
                    win._force_quit = True
                    win.close()
                    win.deleteLater()
                    _QAPP.processEvents()


if __name__ == "__main__":
    unittest.main()
