from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from zapret_gui import APP_VERSION
from zapret_gui import backend as bk
from zapret_gui import config as cfg_mod
from zapret_gui import help_content as hc
from zapret_gui import interface_text as it_mod
from zapret_gui import site_probe
from zapret_gui import tg_proxy as tg
from zapret_gui import windivert_guard


class TestV320Integration(unittest.TestCase):
    def test_app_version_bumped(self) -> None:
        self.assertEqual(APP_VERSION, "3.3.0")

    def test_help_and_i18n_contain_v320_entries(self) -> None:
        titles = [t for t, _ in hc.HELP_SECTIONS]
        self.assertTrue(any("3.2.0" in t for t in titles))
        for key in (
            "Сайт не открывается?",
            "Раздавать по Wi-Fi (LAN)",
            "QR-код для телефона",
            "Split-DNS",
            "Kill Switch",
            "+ Бесплатный WARP",
            "Проверить задержки",
        ):
            self.assertIn(key, it_mod.ENGLISH)
            self.assertIn(key, it_mod.TATAR)

    def test_backend_probe_url_quick_uses_staged_probe(self) -> None:
        fake_res = site_probe.StagedProbeResult(
            name="example.com",
            url="https://example.com",
            domain="example.com",
            ok=True,
            failed_stage="",
            http_code="200",
            bytes_read=40960,
            dns_ms=10.0,
            tcp_ms=20.0,
            tls_ms=40.0,
            total_ms=125.0,
            quic_ok=None,
            detail="HTTP 200, 40960 байт за 125 мс",
        )
        with mock.patch.object(site_probe, "probe_url_staged", return_value=fake_res) as m_probe:
            ok, sec = bk._probe_url_quick("https://example.com")
        self.assertTrue(ok)
        self.assertAlmostEqual(sec, 0.125, places=3)
        m_probe.assert_called_once_with(
            "https://example.com",
            min_bytes=36864,
            timeout=4.0,
            check_quic=False,
            require_min_bytes=False,
        )

    def test_backend_quick_connectivity_formats_staged_details(self) -> None:
        def _fake_probe(url: str, name: str = "", **_kwargs) -> site_probe.StagedProbeResult:
            if "discord.com" in url:
                return site_probe.StagedProbeResult(
                    name=name,
                    url=url,
                    domain="discord.com",
                    ok=False,
                    failed_stage="TLS",
                    http_code="000",
                    bytes_read=0,
                    dns_ms=12.0,
                    tcp_ms=25.0,
                    tls_ms=0.0,
                    total_ms=3000.0,
                    quic_ok=None,
                    detail="Ошибка TLS/SNI-рукопожатия",
                )
            return site_probe.StagedProbeResult(
                name=name,
                url=url,
                domain="example.com",
                ok=True,
                failed_stage="",
                http_code="200",
                bytes_read=1024,
                dns_ms=5.0,
                tcp_ms=15.0,
                tls_ms=35.0,
                total_ms=120.0,
                quic_ok=None,
                detail="HTTP 200",
            )

        with mock.patch.object(bk, "read_list_file", return_value=""), mock.patch.object(
            site_probe, "probe_url_staged", side_effect=_fake_probe
        ):
            results = bk.run_quick_connectivity_test("C:/nonexistent")

        self.assertGreaterEqual(len(results), 7)
        yt = next(r for r in results if r.name == "YouTube")
        self.assertTrue(yt.ok)
        self.assertIn("Доступен (120 мс)", yt.detail)

        dc = next(r for r in results if r.name == "Discord")
        self.assertFalse(dc.ok)
        self.assertIn("Этап TLS:", dc.detail)

    def test_backend_diagnostics_windivert_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stuck = windivert_guard.WinDivertHealth(
                state="STOP_PENDING",
                stuck_stop_pending=True,
                drivers={"WinDivert": "STOP_PENDING", "WinDivert14": "NOT_INSTALLED"},
                detail="Драйвер WinDivert завис в состоянии STOP_PENDING.",
                advice="Перезагрузите ПК.",
            )
            with mock.patch.object(windivert_guard, "check_windivert_health", return_value=stuck), mock.patch.object(
                bk, "query_service_state", return_value="STOPPED"
            ), mock.patch.object(bk, "get_winws_pids", return_value=[]):
                items = bk.run_diagnostics(tmp)
            wd_item = next(i for i in items if i.key == "windivert_health")
            self.assertEqual(wd_item.status, "warn")
            self.assertIn("STOP_PENDING", wd_item.detail)
            self.assertIn("Перезагрузите ПК", wd_item.detail)

            clean = windivert_guard.WinDivertHealth(
                state="RUNNING",
                stuck_stop_pending=False,
                drivers={"WinDivert": "RUNNING", "WinDivert14": "NOT_INSTALLED"},
                detail="WinDivert: RUNNING, WinDivert14: NOT_INSTALLED",
                advice="",
            )
            with mock.patch.object(windivert_guard, "check_windivert_health", return_value=clean), mock.patch.object(
                bk, "query_service_state", return_value="RUNNING"
            ), mock.patch.object(bk, "get_winws_pids", return_value=[]):
                items_ok = bk.run_diagnostics(tmp)
            wd_ok = next(i for i in items_ok if i.key == "windivert_health")
            self.assertEqual(wd_ok.status, "ok")

    def test_tg_proxy_lan_wrappers_and_local_url(self) -> None:
        secret = "0123456789abcdef0123456789abcdef"
        cfg_lan = {"host": "0.0.0.0", "port": 1443, "secret": secret, "dc_ip": ["4:149.154.167.220"]}
        local_url = tg.build_tg_proxy_url(cfg_lan)
        self.assertIn("server=127.0.0.1", local_url)
        self.assertIn("port=1443", local_url)

        lan_url, eff_ip = tg.get_lan_proxy_url(cfg_lan, lan_ip="192.168.1.42")
        self.assertEqual(eff_ip, "192.168.1.42")
        self.assertIn("server=192.168.1.42", lan_url)

        self.assertEqual(tg.detect_engine(r"C:\tools\TgWsProxy_windows.exe"), "TgWsProxy (Flowseal)")
        self.assertEqual(tg.detect_engine(r"C:\tools\tg-ws-proxy-rs.exe"), "tg-ws-proxy-rs")

        from zapret_gui import tg_lan

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            with mock.patch.object(tg_lan, "ensure_tg_firewall_rule", return_value=(True, "ok")) as m_add, mock.patch.object(
                tg_lan, "remove_tg_firewall_rule", return_value=(True, "removed")
            ) as m_del:
                ok_en, _ = tg.enable_lan_mode(
                    {"host": "127.0.0.1", "port": 1443, "secret": secret, "dc_ip": []},
                    config_path=cfg_path,
                    restart_if_running=False,
                )
                self.assertTrue(ok_en)
                self.assertEqual(tg.load_tg_config(cfg_path)["host"], "0.0.0.0")
                m_add.assert_called_once_with(1443)

                ok_dis, _ = tg.disable_lan_mode(
                    {"host": "0.0.0.0", "port": 1443, "secret": secret, "dc_ip": []},
                    config_path=cfg_path,
                    restart_if_running=False,
                )
                self.assertTrue(ok_dis)
                self.assertEqual(tg.load_tg_config(cfg_path)["host"], "127.0.0.1")
                m_del.assert_called_once()

    def test_mainwindow_v320_widgets_pending_changes_and_vpn_roundtrip(self) -> None:
        from PySide6.QtWidgets import QApplication
        from zapret_gui import ui_main as ui_mod
        from zapret_gui import vpn_killswitch
        from zapret_gui import vpn_page as vp_mod

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            zdir = Path(tmp) / "zapret"
            (zdir / "bin").mkdir(parents=True)
            (zdir / "lists").mkdir(parents=True)
            (zdir / "lists" / "list-general-user.txt").write_text("domain.example.abc\n", encoding="utf-8")
            (zdir / "lists" / "list-exclude-user.txt").write_text("example.ru\n", encoding="utf-8")
            vpn_tmp = Path(tmp) / "vpn"
            store_path = vpn_tmp / "profiles.json"

            fake_cfg = cfg_mod.AppConfig(
                zapret_dir=str(zdir),
                auto_check_updates=False,
                live_metrics_enabled=False,
                minimize_to_tray=False,
            )

            with mock.patch.object(ui_mod, "load_config", return_value=fake_cfg), mock.patch.object(
                ui_mod, "save_config", return_value=None
            ), mock.patch.object(ui_mod.MainWindow, "refresh_all", return_value=None), mock.patch.object(
                vp_mod, "DATA", vpn_tmp
            ), mock.patch.object(
                vp_mod, "STORE", store_path
            ), mock.patch.object(
                vp_mod, "LEGACY_DATA", Path(tmp) / "no_legacy"
            ), mock.patch.object(
                vpn_killswitch, "disable_killswitch", return_value=(True, "Kill Switch отключён")
            ) as m_ks_disable:
                win = ui_mod.MainWindow()
                try:
                    # Troubleshooter button & PendingChangesBar (deduplicated in v3.3.0)
                    self.assertTrue(hasattr(win, "btn_home_doctor"))
                    self.assertFalse(hasattr(win, "btn_diag_doctor"))
                    self.assertFalse(hasattr(win, "btn_ps1"))
                    self.assertFalse(hasattr(win, "sw_home_pulse"))
                    self.assertFalse(hasattr(win, "btn_home_pulse"))
                    self.assertFalse(hasattr(win, "banner_reinstall"))
                    self.assertFalse(hasattr(win, "btn_tg_chk_upd"))
                    self.assertTrue(hasattr(win, "btn_chk_all_upd"))
                    self.assertTrue(hasattr(win, "btn_update_tg"))
                    self.assertTrue(hasattr(win, "chk_auto_updates"))
                    self.assertTrue(hasattr(win, "pending_bar"))
                    self.assertTrue(hasattr(win, "pending_changes"))

                    # AutoStrategyDialog includes PowerShell Flowseal test radio
                    from zapret_gui.ui_dialogs import AutoStrategyDialog
                    adlg = AutoStrategyDialog(str(zdir), win)
                    self.assertTrue(hasattr(adlg, "rb_ps1"))
                    adlg.rb_ps1.setChecked(True)
                    adlg._on_start()
                    self.assertTrue(adlg.launch_ps1_requested)
                    adlg.deleteLater()

                    # TG LAN/QR controls
                    self.assertTrue(hasattr(win, "chk_tg_lan"))
                    self.assertTrue(hasattr(win, "btn_tg_qr"))
                    self.assertTrue(hasattr(win, "lbl_tg_engine"))

                    # Pending changes staging & rollback roundtrip
                    win._installed_strategy = "general.bat"
                    win._saved_yt_mode = "ws-disorder"
                    win._saved_ipset_mode = "none"
                    win._saved_gf_mode = "disabled"
                    win.combo_strategy.addItems(["general.bat", "general (ALT).bat"])
                    win.combo_strategy.setCurrentText("general (ALT).bat")
                    self.assertEqual(win.pending_changes.count(), 1)
                    win.yt_tiles._buttons["ws-fake"].setChecked(True)
                    self.assertEqual(win.pending_changes.count(), 2)
                    win.ip_tiles._buttons["loaded"].setChecked(True)
                    self.assertEqual(win.pending_changes.count(), 3)
                    win.gf_tiles._buttons["all"].setChecked(True)
                    self.assertEqual(win.pending_changes.count(), 4)
                    win.pending_changes.rollback_all()
                    self.assertEqual(win.pending_changes.count(), 0)
                    self.assertEqual(win.combo_strategy.currentText(), "general.bat")
                    self.assertEqual(win.yt_tiles.value(), "ws-disorder")
                    self.assertEqual(win.ip_tiles.value(), "none")
                    self.assertEqual(win.gf_tiles.value(), "disabled")

                    # VPN Pro controls (unified AdBlock DNS & routing mode in v3.3.0)
                    vp = win.vpn_page
                    self.assertFalse(hasattr(vp, "adguard"))
                    self.assertFalse(hasattr(vp, "auto_route_sites"))
                    for attr in (
                        "adblock_check",
                        "adblock_list_combo",
                        "adblock_whitelist_edit",
                        "split_dns_check",
                        "kill_switch_check",
                        "btn_reset_killswitch",
                        "btn_add_warp",
                        "btn_check_latency",
                        "btn_switch_node",
                        "btn_paste_import",
                        "probe_sites",
                    ):
                        self.assertTrue(hasattr(vp, attr), f"Missing VpnPage.{attr}")

                    # Unified AdBlock DNS mode switching (sing-box filters vs AdGuard DNS server)
                    vp.adblock_check.setChecked(True)
                    idx_ag_dns = vp.adblock_list_combo.findData("adguard_dns")
                    self.assertGreaterEqual(idx_ag_dns, 0)
                    vp.adblock_list_combo.setCurrentIndex(idx_ag_dns)
                    self.assertTrue(vp._is_adguard_dns_enabled())
                    self.assertFalse(vp._is_adblock_rules_enabled())

                    # Unified routing mode (auto_probe toggles probe_sites visibility)
                    idx_auto = vp.route_mode.findData("auto_probe")
                    self.assertGreaterEqual(idx_auto, 0)
                    vp.route_mode.setCurrentIndex(idx_auto)
                    vp.sync()
                    self.assertFalse(vp.probe_sites.isHidden())
                    idx_full = vp.route_mode.findData("full")
                    vp.route_mode.setCurrentIndex(idx_full)
                    vp.sync()
                    self.assertTrue(vp.probe_sites.isHidden())

                    # profiles.json persistence round-trip with v3.2.0 / v3.3.0 fields
                    vp.split_dns_check.setChecked(False)
                    vp.adblock_check.setChecked(True)
                    idx_oisd = vp.adblock_list_combo.findData("oisd")
                    self.assertGreaterEqual(idx_oisd, 0)
                    vp.adblock_list_combo.setCurrentIndex(idx_oisd)
                    self.assertTrue(vp._is_adblock_rules_enabled())
                    self.assertFalse(vp._is_adguard_dns_enabled())
                    vp.adblock_whitelist_edit.setText("bank.ru, gosuslugi.ru")
                    vp.kill_switch_check.setChecked(True)
                    vp.save()

                    saved = json.loads(store_path.read_text(encoding="utf-8"))
                    self.assertFalse(saved["split_dns"])
                    self.assertTrue(saved["adblock"])
                    self.assertFalse(saved["adguard"])
                    self.assertEqual(saved["adblock_lists"], ["oisd"])
                    self.assertEqual(saved["adblock_whitelist"], ["bank.ru", "gosuslugi.ru"])
                    self.assertTrue(saved["kill_switch"])

                    # VPN home toggle button color state transitions
                    vp.connecting = False
                    vp.awg = ""
                    vp.sync()
                    self.assertEqual(win.btn_home_vpn.objectName(), "PrimaryBtn")
                    vp.connecting = True
                    vp.sync()
                    self.assertEqual(win.btn_home_vpn.objectName(), "WarnBtn")
                    vp.connecting = False
                    vp.awg = "test"
                    vp.sync()
                    self.assertEqual(win.btn_home_vpn.objectName(), "DangerSolidBtn")
                    vp.awg = ""
                    vp.sync()
                    self.assertEqual(win.btn_home_vpn.objectName(), "PrimaryBtn")

                    # shutdown() must always disable active kill switch
                    vp._killswitch_enabled = True
                    vp.shutdown()
                    m_ks_disable.assert_called()
                    self.assertFalse(vp._killswitch_enabled)

                    # Site troubleshooter doctor callbacks update temp lists cleanly
                    win._doctor_add_general("blocked.example.com")
                    self.assertIn(
                        "blocked.example.com",
                        (zdir / "lists" / "list-general-user.txt").read_text(encoding="utf-8"),
                    )
                    win._doctor_remove_exclude("example.ru")
                    self.assertNotIn(
                        "example.ru",
                        (zdir / "lists" / "list-exclude-user.txt").read_text(encoding="utf-8"),
                    )
                    win._doctor_route_vpn("force.example.com")
                    self.assertIn("force.example.com", vp.get_force_domains())

                    # PendingChanges apply ordering: non-strategy first, single install_service, main-thread remove()
                    call_order: list[str] = []
                    applied_threads: list[int] = []
                    import threading
                    from zapret_gui.pending_changes import PendingChange

                    main_tid = threading.get_ident()
                    win.pending_changes.clear()
                    win.pending_changes.stage(
                        PendingChange(
                            key="strategy",
                            label="Стратегия",
                            old_display="general.bat",
                            new_display="general (ALT11).bat",
                            apply_fn=lambda: (True, "Strat queued"),
                        )
                    )
                    win.pending_changes.stage(
                        PendingChange(
                            key="youtube_ws",
                            label="YouTube WS",
                            old_display="disabled",
                            new_display="ws-disorder2",
                            apply_fn=lambda: (call_order.append("youtube_ws") or True, "YT set"),
                        )
                    )
                    win.pending_changes.changed.connect(
                        lambda _c: applied_threads.append(threading.get_ident())
                    )

                    def _fake_run_async(fn, on_done, *args, busy_text=None):
                        res = fn(*args)
                        on_done(res)

                    with (
                        mock.patch.object(win, "_ensure_admin_ui", return_value=True),
                        mock.patch.object(win, "_run_async", side_effect=_fake_run_async),
                        mock.patch.object(
                            bk,
                            "install_service",
                            side_effect=lambda _z, b: (call_order.append(f"install:{b}") or True, "Installed"),
                        ) as m_inst,
                        mock.patch.object(bk, "restart_service") as m_rest,
                        mock.patch.object(win, "refresh_all"),
                    ):
                        win._on_apply_pending_changes()

                    self.assertEqual(call_order, ["youtube_ws", "install:general (ALT11).bat"])
                    self.assertEqual(m_inst.call_count, 1)
                    m_rest.assert_not_called()
                    self.assertEqual(win.pending_changes.count(), 0)
                    self.assertTrue(all(tid == main_tid for tid in applied_threads))

                    # Setting alone (youtube_ws without strategy) must rebuild binPath via install_service once
                    call_order.clear()
                    win.pending_changes.stage(
                        PendingChange(
                            key="youtube_ws",
                            label="YouTube WS",
                            old_display="ws-disorder2",
                            new_display="ws-fake",
                            apply_fn=lambda: (call_order.append("youtube_ws") or True, "YT set"),
                        )
                    )
                    fake_status = bk.ZapretStatus(
                        zapret_dir=str(zdir),
                        zapret_dir_valid=True,
                        local_version="2.0.0",
                        is_admin=True,
                        zapret_service_state="RUNNING",
                        windivert_state="RUNNING",
                        active_strategy="general (ALT11)",
                    )
                    with (
                        mock.patch.object(win, "_ensure_admin_ui", return_value=True),
                        mock.patch.object(win, "_run_async", side_effect=_fake_run_async),
                        mock.patch.object(bk, "get_status", return_value=fake_status),
                        mock.patch.object(
                            bk,
                            "install_service",
                            side_effect=lambda _z, b: (call_order.append(f"install:{b}") or True, "Installed"),
                        ) as m_inst2,
                        mock.patch.object(bk, "restart_service") as m_rest2,
                        mock.patch.object(win, "refresh_all"),
                    ):
                        win._on_apply_pending_changes()
                    self.assertEqual(call_order, ["youtube_ws", "install:general (ALT11).bat"])
                    self.assertEqual(m_inst2.call_count, 1)
                    m_rest2.assert_not_called()

                    # Clean close
                    win._timer.stop()
                    win._pulse_timer.stop()
                    if getattr(win, "tray", None) is not None:
                        win.tray.hide()
                finally:
                    win._force_quit = True
                    win.close()
                    win.deleteLater()
                    app.processEvents()


class TestPs1Orchestration(unittest.TestCase):
    def test_parse_ps1_best_strategy(self) -> None:
        available = ["general.bat", "general (ALT11).bat", "general (FAKE TLS AUTO ALT3).bat"]
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)

            ok_file = tdir / "ok.txt"
            ok_file.write_text("=== ANALYTICS ===\nBest strategy: general (ALT11).bat\n", encoding="utf-8")
            self.assertEqual(bk.parse_ps1_best_strategy(ok_file, available), "general (ALT11).bat")

            ci_file = tdir / "ci.txt"
            ci_file.write_text("best strategy: GENERAL (alt11).bat\n", encoding="utf-8")
            self.assertEqual(bk.parse_ps1_best_strategy(ci_file, available), "general (ALT11).bat")

            for bad_content in (
                "Best strategy: \n",
                "Best strategy: None\n",
                "Best strategy: null\n",
                "Best strategy: ..\\evil.bat\n",
                "Best strategy: unknown.bat\n",
                "No winner line here\n",
            ):
                bad_file = tdir / "bad.txt"
                bad_file.write_text(bad_content, encoding="utf-8")
                self.assertIsNone(bk.parse_ps1_best_strategy(bad_file, available), bad_content)

    def test_find_new_ps1_result_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            res_dir = run_dir / "utils" / "test results"
            res_dir.mkdir(parents=True)
            old_file = res_dir / "test_results_2026-01-01_00-00-00.txt"
            old_file.write_text("old", encoding="utf-8")
            os.utime(old_file, (1000, 1000))

            before = {old_file.name}
            self.assertIsNone(bk.find_new_ps1_result_file(run_dir, before, 2000.0))

            new1 = res_dir / "test_results_2026-12-30_14-00-00.txt"
            new1.write_text("new1", encoding="utf-8")
            os.utime(new1, (2010, 2010))
            new2 = res_dir / "test_results_2026-12-30_14-05-00.txt"
            new2.write_text("new2", encoding="utf-8")
            os.utime(new2, (2020, 2020))

            found = bk.find_new_ps1_result_file(run_dir, before, 2000.0)
            self.assertEqual(found, new2)

    def test_run_ps1_tests_and_reinstall_flows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zdir = Path(tmp)
            (zdir / "bin").mkdir()
            (zdir / "bin" / "winws2.exe").write_bytes(b"mz")
            (zdir / "lists").mkdir()
            (zdir / "utils" / "test results").mkdir(parents=True)
            (zdir / "service.bat").write_text('set "LOCAL_VERSION=2.0.0"\n', encoding="utf-8")
            (zdir / "general.bat").write_text("@echo off\n", encoding="utf-8")
            (zdir / "general (ALT11).bat").write_text("@echo off\n", encoding="utf-8")
            (zdir / "utils" / "test zapret.ps1").write_text("Write-Host ok\n", encoding="utf-8")

            # Not admin -> error
            with mock.patch.object(bk, "is_admin", return_value=False):
                ok, bat, msg = bk.run_ps1_tests_and_reinstall(str(zdir))
                self.assertFalse(ok)
                self.assertIsNone(bat)
                self.assertIn("администратор", msg.lower())

            # Winner written during test -> remove service once, wait, install best
            class _FakeProcWriteWinner:
                def __init__(self, *args, **kwargs) -> None:
                    self.waited = False

                def wait(self) -> int:
                    out = zdir / "utils" / "test results" / "test_results_2026-12-30_14-50-00.txt"
                    out.write_text("Best strategy: general (ALT11).bat\n", encoding="utf-8")
                    self.waited = True
                    return 0

            with (
                mock.patch.object(bk, "is_admin", return_value=True),
                mock.patch.object(bk, "_is_system_service_dir", return_value=True),
                mock.patch.object(bk, "query_service_state", return_value="RUNNING"),
                mock.patch.object(bk, "_remove_zapret_service_only", return_value=(True, "removed")) as m_rm,
                mock.patch.object(bk.subprocess, "Popen", side_effect=_FakeProcWriteWinner),
                mock.patch.object(bk, "install_service", return_value=(True, "Installed")) as m_inst,
            ):
                ok, bat, msg = bk.run_ps1_tests_and_reinstall(str(zdir), previous_strategy="general.bat")
                self.assertTrue(ok)
                self.assertEqual(bat, "general (ALT11).bat")
                self.assertIn("general (ALT11)", msg)
                m_rm.assert_called_once()
                m_inst.assert_called_once_with(str(zdir), "general (ALT11).bat")

            # No report written (user closed early) -> restore previous strategy
            class _FakeProcCancelled:
                def __init__(self, *args, **kwargs) -> None:
                    pass

                def wait(self) -> int:
                    return 1

            with (
                mock.patch.object(bk, "is_admin", return_value=True),
                mock.patch.object(bk, "_is_system_service_dir", return_value=True),
                mock.patch.object(bk, "query_service_state", return_value="RUNNING"),
                mock.patch.object(bk, "_remove_zapret_service_only", return_value=(True, "removed")),
                mock.patch.object(bk.subprocess, "Popen", side_effect=_FakeProcCancelled),
                mock.patch.object(bk, "install_service", return_value=(True, "Restored")) as m_inst2,
            ):
                ok, bat, msg = bk.run_ps1_tests_and_reinstall(str(zdir), previous_strategy="general.bat")
                self.assertTrue(ok)
                self.assertEqual(bat, "general.bat")
                self.assertIn("восстановлена", msg)
                m_inst2.assert_called_once_with(str(zdir), "general.bat")


if __name__ == "__main__":
    unittest.main()
