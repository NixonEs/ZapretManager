from __future__ import annotations

import os
import shutil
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

from zapret_gui import APP_VERSION
from zapret_gui import backend as bk
from zapret_gui import config as cfg_mod
from zapret_gui import tg_proxy as tg


def _resolve_test_zdir() -> str:
    env_dir = os.environ.get("ZAPRET_TEST_DIR", "").strip()
    if env_dir and bk.validate_zapret_dir(env_dir):
        return env_dir
    vendor_dir = ROOT / "vendor" / "zapret-2.0.0"
    if bk.validate_zapret_dir(str(vendor_dir)):
        return str(vendor_dir)
    return cfg_mod.detect_zapret_dir()


ZDIR = _resolve_test_zdir()


class TestBackend(unittest.TestCase):
    def test_validate_dir_and_version(self) -> None:
        self.assertTrue(bk.validate_zapret_dir(ZDIR))
        self.assertFalse(bk.validate_zapret_dir(""))
        self.assertFalse(bk.validate_zapret_dir("   "))
        detected = cfg_mod.detect_zapret_dir()
        self.assertTrue(bk.validate_zapret_dir(detected))
        self.assertEqual(bk.get_local_version(ZDIR), "2.0.0")

    def test_list_and_parse_all_strategies(self) -> None:
        strategies = bk.list_strategies(ZDIR)
        self.assertEqual(len(strategies), 24)
        self.assertIn("general.bat", strategies)
        self.assertIn("general (FAKE TLS AUTO ALT3).bat", strategies)
        for bat in strategies:
            args = bk.parse_strategy_bat(ZDIR, bat)
            self.assertTrue(args.startswith("--chdir "), f"{bat} missing --chdir")
            self.assertNotIn("%BIN%", args)
            self.assertNotIn("%LISTS%", args)
            self.assertNotIn("%LUA%", args)
            self.assertNotIn("%GameFilter", args)
            self.assertNotIn("%YoutubeWS", args)

    def test_parse_matches_installed_registry_strategy(self) -> None:
        strategy, image_path = bk.get_service_registry_info()
        if not strategy or not image_path:
            self.skipTest("Zapret service is not installed in registry")
        parsed = bk.parse_strategy_bat(ZDIR, f"{strategy}.bat")
        # Extract args after winws2.exe" in registry ImagePath
        marker = 'winws2.exe" '
        idx = image_path.lower().find(marker)
        self.assertNotEqual(idx, -1)
        reg_args = image_path[idx + len(marker) :]
        self.assertEqual(parsed, reg_args)

    def test_validate_port_range(self) -> None:
        self.assertEqual(bk.validate_port_range("1024-65535"), "1024-65535")
        self.assertEqual(bk.validate_port_range("80, 443, 1024-1934, 1936-65535"), "80,443,1024-1934,1936-65535")
        self.assertIsNone(bk.validate_port_range(""))
        self.assertIsNone(bk.validate_port_range("0-100"))
        self.assertIsNone(bk.validate_port_range("100-70000"))
        self.assertIsNone(bk.validate_port_range("5000-1000"))
        self.assertIsNone(bk.validate_port_range("abc"))

    def test_settings_roundtrip_on_temp_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "lists").mkdir()
            (tdir / "utils").mkdir()
            (tdir / "bin").mkdir()
            shutil.copy2(Path(ZDIR) / "lists" / "ipset-all.txt", tdir / "lists" / "ipset-all.txt")
            shutil.copy2(Path(ZDIR) / "lists" / "ipset-all.txt.backup", tdir / "lists" / "ipset-all.txt.backup")

            ok, _ = bk.set_game_filter(str(tdir), "all", "1024-2000", "3000-4000")
            self.assertTrue(ok)
            gf = bk.get_game_filter(str(tdir))
            self.assertEqual(gf.mode, "all")
            self.assertEqual(gf.tcp_range, "1024-2000")
            self.assertEqual(gf.udp_range, "3000-4000")

            ok, _ = bk.set_youtube_ws(str(tdir), "ws-disorder2")
            self.assertTrue(ok)
            self.assertEqual(bk.get_youtube_ws(str(tdir)), "ws-disorder2")

            ok, _ = bk.set_ipset_mode(str(tdir), "any")
            self.assertTrue(ok)
            self.assertEqual(bk.get_ipset_info(str(tdir))[0], "any")

            ok, _ = bk.set_ipset_mode(str(tdir), "loaded")
            self.assertTrue(ok)
            self.assertEqual(bk.get_ipset_info(str(tdir))[0], "loaded")

            bk.set_check_updates(str(tdir), True)
            self.assertTrue(bk.get_check_updates(str(tdir)))
            bk.set_check_updates(str(tdir), False)
            self.assertFalse(bk.get_check_updates(str(tdir)))

    def test_active_fakes_real_dir(self) -> None:
        fakes = bk.get_active_fakes(ZDIR)
        self.assertGreater(len(fakes.available_fakes), 10)
        self.assertNotEqual(fakes.current_discord, "(не найдено)")
        self.assertNotEqual(fakes.current_game, "(не найдено)")

    def test_diagnostics_and_browser_scan(self) -> None:
        self.assertEqual(bk.query_service_state("BFE"), "RUNNING")
        diags = bk.run_diagnostics(ZDIR)
        self.assertGreaterEqual(len(diags), 10)
        self.assertTrue(any(d.key == "vpn" for d in diags))
        ru, other, browsers = bk.scan_browser_domains(ZDIR)
        self.assertIsInstance(ru, list)
        self.assertIsInstance(other, list)
        self.assertIsInstance(browsers, list)

    def test_user_lists_no_duplicates_with_system_exclude(self) -> None:
        sys_excl = {
            l.strip().lower()
            for l in bk.read_list_file(ZDIR, "list-exclude.txt").splitlines()
            if l.strip() and not l.strip().startswith("#")
        }
        user_excl = [
            l.strip().lower()
            for l in bk.read_list_file(ZDIR, "list-exclude-user.txt").splitlines()
            if l.strip() and not l.strip().startswith("#")
        ]
        self.assertEqual(len(user_excl), len(set(user_excl)))
        self.assertEqual(sys_excl.intersection(user_excl), set())

    def test_bundled_zapret_priority_and_sanitized_template(self) -> None:
        vendor_dir = ROOT / "vendor" / "zapret-2.0.0"
        self.assertTrue(bk.validate_zapret_dir(str(vendor_dir)))
        strategies = bk.list_strategies(str(vendor_dir))
        self.assertEqual(len(strategies), 24)
        for bat in strategies:
            args = bk.parse_strategy_bat(str(vendor_dir), bat)
            self.assertTrue(args.startswith("--chdir "))

        allowed_template = {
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
        local_user = Path.home().name.strip().lower()
        for fn, allowed in allowed_template.items():
            txt = bk.read_list_file(str(vendor_dir), fn)
            if len(local_user) >= 3:
                self.assertNotIn(local_user, txt.lower(), f"Found local username in vendor {fn}")
            for line in txt.splitlines():
                entry = line.strip()
                if not entry or entry.startswith("#"):
                    continue
                self.assertIn(entry.lower(), allowed, f"Unexpected template entry {entry} in {fn}")

        with tempfile.TemporaryDirectory() as tmp:
            fake_app = Path(tmp)
            fake_bundled = fake_app / "zapret"
            shutil.copytree(vendor_dir, fake_bundled)
            with mock.patch.object(cfg_mod, "get_app_dir", return_value=fake_app):
                bundled = cfg_mod.get_bundled_zapret_dir()
                self.assertEqual(bundled, fake_bundled.resolve())
                detected = cfg_mod.detect_zapret_dir()
                self.assertEqual(Path(detected).resolve(), fake_bundled.resolve())

    def test_is_path_risky_and_safe_copy(self) -> None:
        risky_ascii, _ = cfg_mod.is_path_risky_for_service(r"C:\ZapretManager\zapret")
        self.assertFalse(risky_ascii)

        risky_cyr, reason_cyr = cfg_mod.is_path_risky_for_service(r"C:\Users\Вася\Desktop\zapret")
        self.assertTrue(risky_cyr)
        self.assertIn("кириллиц", reason_cyr)

        with mock.patch.dict("os.environ", {"OneDrive": r"C:\Users\Test\OneDrive"}):
            risky_od, reason_od = cfg_mod.is_path_risky_for_service(r"C:\Users\Test\OneDrive\Desktop\zapret")
            self.assertTrue(risky_od)
            self.assertIn("OneDrive", reason_od)

        vendor_dir = ROOT / "vendor" / "zapret-2.0.0"
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "SafeZapret"
            ok, target, _ = bk.copy_zapret_to_safe_dir(str(vendor_dir), str(dst))
            self.assertTrue(ok)
            self.assertTrue(bk.validate_zapret_dir(target))
            # Custom user list in destination should be preserved on subsequent copy
            (Path(target) / "lists" / "list-general-user.txt").write_text("custom.example.org\n", encoding="utf-8")
            ok2, _, _ = bk.copy_zapret_to_safe_dir(str(vendor_dir), str(dst))
            self.assertTrue(ok2)
            self.assertIn(
                "custom.example.org",
                (Path(target) / "lists" / "list-general-user.txt").read_text(encoding="utf-8"),
            )

    def test_version_comparison(self) -> None:
        self.assertTrue(bk.is_newer_version("2.0.1", "2.0.0"))
        self.assertTrue(bk.is_newer_version("2.10.0", "2.2.0"))
        self.assertTrue(bk.is_newer_version("2.0.0", "1.10.4"))
        self.assertTrue(bk.is_newer_version("2.0.1", "2.0.1b"))
        self.assertFalse(bk.is_newer_version("2.0.0", "2.0.0"))
        self.assertFalse(bk.is_newer_version("2.0.0", "2.0.1"))
        self.assertFalse(bk.is_newer_version("2.0.1b", "2.0.1"))

    def test_safe_extract_rejects_zip_slip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "evil.zip"
            out = Path(tmp) / "out"
            out.mkdir()
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../evil.txt", "oops")
            with self.assertRaises(ValueError):
                bk._safe_extract_zip(zpath, out)

    def test_apply_zapret_archive_preserves_user_data_and_rolls_back(self) -> None:
        vendor_dir = ROOT / "vendor" / "zapret-2.0.0"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            target = tmp_p / "zapret"
            shutil.copytree(vendor_dir, target)

            # Customize user lists and settings in target
            (target / "lists" / "list-exclude-user.txt").write_text("mybank.ru\n", encoding="utf-8")
            (target / "lists" / "list-general-user.txt").write_text("mysite.org\n", encoding="utf-8")
            (target / "lists" / "ipset-exclude-user.txt").write_text("203.0.113.113/32\n1.2.3.4/32\n", encoding="utf-8")
            bk.set_youtube_ws(str(target), "ws-disorder2")
            bk.set_game_filter(str(target), "udp", "1024-65535", "5000-6000")
            bk.set_ipset_mode(str(target), "none")
            bk.set_check_updates(str(target), False)

            # Build synthetic 2.0.1 release zip with nested folder
            src_201 = tmp_p / "src_201"
            shutil.copytree(vendor_dir, src_201)
            sb = (src_201 / "service.bat").read_text(encoding="utf-8")
            (src_201 / "service.bat").write_text(
                sb.replace('set "LOCAL_VERSION=2.0.0"', 'set "LOCAL_VERSION=2.0.1"'),
                encoding="utf-8",
            )
            (src_201 / "general (NEW).bat").write_text("@echo off\n", encoding="utf-8")
            if (src_201 / "general (EXP).bat").exists():
                (src_201 / "general (EXP).bat").unlink()
            # Simulate fresh ipset-all.txt in new release
            (src_201 / "lists" / "ipset-all.txt").write_text("8.8.8.0/24\n", encoding="utf-8")

            zip_201 = tmp_p / "zapret-discord-youtube-2.0.1.zip"
            with zipfile.ZipFile(zip_201, "w") as zf:
                for p in src_201.rglob("*"):
                    if p.is_file():
                        arc = Path("zapret-discord-youtube-2.0.1") / p.relative_to(src_201)
                        zf.write(p, arc.as_posix())

            ok, msg = bk.apply_zapret_archive(str(target), zip_201, manage_service=False)
            self.assertTrue(ok, msg)
            self.assertEqual(bk.get_local_version(str(target)), "2.0.1")
            self.assertTrue((target / "general (NEW).bat").is_file())
            self.assertFalse((target / "general (EXP).bat").exists())

            # User customizations preserved
            self.assertIn("mybank.ru", (target / "lists" / "list-exclude-user.txt").read_text(encoding="utf-8"))
            self.assertIn("mysite.org", (target / "lists" / "list-general-user.txt").read_text(encoding="utf-8"))
            self.assertIn("1.2.3.4/32", (target / "lists" / "ipset-exclude-user.txt").read_text(encoding="utf-8"))
            self.assertEqual(bk.get_youtube_ws(str(target)), "ws-disorder2")
            gf = bk.get_game_filter(str(target))
            self.assertEqual(gf.mode, "udp")
            self.assertEqual(gf.udp_range, "5000-6000")
            self.assertEqual(bk.get_ipset_info(str(target))[0], "none")
            self.assertIn("8.8.8.0/24", (target / "lists" / "ipset-all.txt.backup").read_text(encoding="utf-8"))
            self.assertFalse(bk.get_check_updates(str(target)))

            # Invalid archive does not corrupt target
            bad_zip = tmp_p / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("readme.txt", "not zapret")
            ok_bad, _ = bk.apply_zapret_archive(str(target), bad_zip, manage_service=False)
            self.assertFalse(ok_bad)
            self.assertEqual(bk.get_local_version(str(target)), "2.0.1")

    def test_tg_proxy_config_url_stats_and_vendor(self) -> None:
        vendor_tg = ROOT / "vendor" / "tg-proxy"
        exe = vendor_tg / "TgWsProxy_windows.exe"
        self.assertTrue(exe.is_file())
        self.assertEqual(exe.read_bytes()[:2], b"MZ")
        self.assertFalse((vendor_tg / "config.json").exists())
        self.assertEqual(tg.get_tg_local_version(str(exe)), "1.12.0")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            cfg_path = tmp_p / "config.json"
            cfg = tg.default_tg_config()
            cfg["port"] = 1080
            cfg["dc_ip"] = ["4:149.154.167.220"]
            ok, _ = tg.save_tg_config(cfg, cfg_path)
            self.assertTrue(ok)
            loaded = tg.load_tg_config(cfg_path)
            self.assertEqual(loaded["port"], 1080)
            self.assertEqual(loaded["dc_ip"], ["4:149.154.167.220"])

            bad_port = dict(cfg, port=99999)
            self.assertFalse(tg.save_tg_config(bad_port, cfg_path)[0])
            bad_secret = dict(cfg, secret="xyz")
            self.assertFalse(tg.save_tg_config(bad_secret, cfg_path)[0])

            url = tg.build_tg_proxy_url({"host": "0.0.0.0", "port": 1443, "secret": "a" * 32})
            self.assertEqual(url, f"tg://proxy?server=127.0.0.1&port=1443&secret=dd{'a' * 32}")

            log_p = tmp_p / "proxy.log"
            log_p.write_text(
                "2026-12-07 21:47:31  INFO   tg-mtproto-proxy  stats: total=3004 active=8 ws=790 cf=2214 up=200.6MB down=98.1MB\n",
                encoding="utf-8",
            )
            stats = tg.parse_latest_stats(log_p)
            self.assertIn("Активно: 8", stats)
            self.assertIn("WS: 790", stats)
            fields = tg.parse_stats_fields(log_p)
            self.assertEqual(fields["active"], "8")
            self.assertEqual(fields["total"], "3004")
            self.assertEqual(fields["ws"], "790")
            self.assertEqual(fields["cf"], "2214")
            self.assertEqual(fields["up"], "200.6MB")
            self.assertEqual(fields["down"], "98.1MB")
            self.assertEqual(tg.parse_stats_fields(tmp_p / "missing.log"), {})

            fake_app = tmp_p / "app"
            bundled_dir = fake_app / "tg-proxy"
            bundled_dir.mkdir(parents=True)
            bundled_exe = bundled_dir / "TgWsProxy_windows.exe"
            bundled_exe.write_bytes(b"MZ")
            with mock.patch.object(cfg_mod, "get_app_dir", return_value=fake_app):
                self.assertEqual(cfg_mod.get_bundled_tg_proxy_exe(), bundled_exe.resolve())
                self.assertEqual(Path(cfg_mod.detect_tg_proxy_exe()).resolve(), bundled_exe.resolve())

    def test_v120_benchmark_helpers_and_sanitized_report(self) -> None:
        self.assertEqual(APP_VERSION, "2.0.0")

        quick = bk.select_benchmark_strategies(ZDIR, full=False)
        full = bk.select_benchmark_strategies(ZDIR, full=True)
        self.assertEqual(len(quick), 10)
        self.assertEqual(len(full), 24)

        ranked = bk.rank_strategy_results([
            bk.StrategyBenchResult("a.bat", 4, 5, 120, ""),
            bk.StrategyBenchResult("b.bat", 5, 5, 300, ""),
            bk.StrategyBenchResult("c.bat", 5, 5, 150, ""),
            bk.StrategyBenchResult("d.bat", 0, 5, 0, ""),
        ])
        self.assertEqual([r.bat_name for r in ranked], ["c.bat", "b.bat", "a.bat", "d.bat"])

        scrubbed = bk.sanitize_report_text(
            f"Path: {Path.home()}\\test | secret=dd0123456789abcdef0123456789abcdef"
        )
        self.assertIn("%USERPROFILE%", scrubbed)
        self.assertNotIn("0123456789abcdef0123456789abcdef", scrubbed)

        report = bk.build_diagnostic_report(
            ZDIR,
            tg_status=tg.get_tg_status(""),
            diag_items=[bk.DiagnosticItem("bfe", "BFE", "ok", "Running")],
            test_results=[bk.ConnectivityResult("YouTube", "https://www.youtube.com", "200", 0.5, True, "Доступен")],
        )
        self.assertIn("ZapretManager v2.0.0 Report", report)
        self.assertIn("TG WS Proxy:", report)
        self.assertIn("YouTube: HTTP 200", report)
        self.assertNotIn(str(Path.home()), report)

    def test_v200_app_self_update_helpers(self) -> None:
        rel = bk.parse_app_release_payload(
            {
                "tag_name": "v2.1.0",
                "html_url": "https://github.com/NixonEs/ZapretManager/releases/tag/v2.1.0",
                "body": "Новые функции и фиксы",
                "assets": [
                    {
                        "name": "ZapretManager-v2.1.0-portable.zip",
                        "browser_download_url": "https://example.invalid/ZapretManager-v2.1.0-portable.zip",
                    }
                ],
            },
            local_version="2.0.0",
        )
        self.assertTrue(rel.update_available)
        self.assertEqual(rel.remote_version, "2.1.0")
        self.assertTrue(rel.zip_url.endswith("ZapretManager-v2.1.0-portable.zip"))

        rel_same = bk.parse_app_release_payload({"tag_name": "v2.0.0", "assets": []}, local_version="2.0.0")
        self.assertFalse(rel_same.update_available)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            good_zip = tmp_p / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("ZapretManager/ZapretManager.exe", b"MZ")
                zf.writestr("ZapretManager/_internal/base.pyd", b"pyd")
                zf.writestr("ZapretManager/README.txt", "ok")

            stage_ok = tmp_p / "stage_ok"
            ok, payload_dir, err = bk.stage_app_update_zip(good_zip, stage_ok)
            self.assertTrue(ok, err)
            self.assertIsNotNone(payload_dir)
            self.assertTrue((payload_dir / "ZapretManager.exe").is_file())

            script = bk.generate_self_update_script(payload_dir, tmp_p / "app", 12345, stage_ok)
            self.assertIn("12345", script)
            self.assertIn("ZapretManager.exe", script)
            self.assertIn("_internal", script)

            bad_zip = tmp_p / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("readme.txt", "incomplete")
            ok_bad, _, _ = bk.stage_app_update_zip(bad_zip, tmp_p / "stage_bad")
            self.assertFalse(ok_bad)

            slip_zip = tmp_p / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            ok_slip, _, _ = bk.stage_app_update_zip(slip_zip, tmp_p / "stage_slip")
            self.assertFalse(ok_slip)

    def test_v130_config_ui_state_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "app_config.json"
            cfg = cfg_mod.AppConfig(
                zapret_dir=ZDIR,
                window_width=1320,
                window_height=860,
                window_x=120,
                window_y=80,
                last_tab=2,
            )
            cfg_mod.save_config(cfg, cfg_file)
            loaded = cfg_mod.load_config(cfg_file)
            self.assertEqual(loaded.window_width, 1320)
            self.assertEqual(loaded.window_height, 860)
            self.assertEqual(loaded.window_x, 120)
            self.assertEqual(loaded.window_y, 80)
            self.assertEqual(loaded.last_tab, 2)

            # Out-of-bounds values clamp cleanly
            cfg_bad = cfg_mod.AppConfig(
                zapret_dir=ZDIR,
                window_width=200,
                window_height=100,
                last_tab=99,
            )
            cfg_mod.save_config(cfg_bad, cfg_file)
            clamped = cfg_mod.load_config(cfg_file)
            self.assertEqual(clamped.window_width, 960)
            self.assertEqual(clamped.window_height, 640)
            self.assertEqual(clamped.last_tab, 5)


if __name__ == "__main__":
    unittest.main()
