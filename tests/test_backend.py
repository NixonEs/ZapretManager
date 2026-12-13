from __future__ import annotations

import atexit
import os
import shutil
import sqlite3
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
from zapret_gui import metrics as mt
from zapret_gui import tg_proxy as tg


def _create_synthetic_zapret(base: Path) -> Path:
    zdir = base / "zapret-synthetic"
    (zdir / "bin").mkdir(parents=True, exist_ok=True)
    (zdir / "lists").mkdir(parents=True, exist_ok=True)
    (zdir / "utils").mkdir(parents=True, exist_ok=True)
    (zdir / "lua").mkdir(parents=True, exist_ok=True)
    (zdir / "service.bat").write_text('set "LOCAL_VERSION=2.0.0"\n', encoding="utf-8")
    (zdir / "general.bat").write_text(
        'start "zapret: general" /min "%BIN%winws2.exe" --wf-tcp=443 --hostlist="%LISTS%list-general.txt" --new\n',
        encoding="utf-8",
    )
    (zdir / "bin" / "winws2.exe").write_bytes(b"MZ")
    (zdir / "lists" / "list-general.txt").write_text("youtube.com\n", encoding="utf-8")
    (zdir / "lists" / "list-exclude.txt").write_text("gosuslugi.ru\n", encoding="utf-8")
    (zdir / "lists" / "list-exclude-user.txt").write_text("rutube.ru\n", encoding="utf-8")
    (zdir / "lists" / "ipset-all.txt").write_text("203.0.113.113/32\n", encoding="utf-8")
    (zdir / "lists" / "ipset-all.txt.backup").write_text("1.2.3.4/24\n", encoding="utf-8")
    (zdir / "utils" / "game_filter.enabled").write_text("all\n", encoding="utf-8")
    (zdir / "utils" / "youtube_ws.enabled").write_text("ws-disorder\n", encoding="utf-8")
    return zdir


def _resolve_test_zdir() -> tuple[str, bool]:
    env_dir = os.environ.get("ZAPRET_TEST_DIR", "").strip()
    if env_dir and bk.validate_zapret_dir(env_dir):
        return env_dir, True
    vendor_dir = ROOT / "vendor" / "zapret-2.0.0"
    if bk.validate_zapret_dir(str(vendor_dir)):
        return str(vendor_dir), True
    detected = cfg_mod.detect_zapret_dir()
    if bk.validate_zapret_dir(detected):
        return detected, True
    tmp_dir = tempfile.TemporaryDirectory(prefix="zapret_synth_test_")
    atexit.register(tmp_dir.cleanup)
    return str(_create_synthetic_zapret(Path(tmp_dir.name))), False


ZDIR, HAS_REAL_VENDOR = _resolve_test_zdir()


class TestBackend(unittest.TestCase):
    def test_validate_dir_and_version(self) -> None:
        self.assertTrue(bk.validate_zapret_dir(ZDIR))
        self.assertFalse(bk.validate_zapret_dir(""))
        self.assertFalse(bk.validate_zapret_dir("   "))
        if HAS_REAL_VENDOR:
            detected = cfg_mod.detect_zapret_dir()
            self.assertTrue(bk.validate_zapret_dir(detected))
        self.assertEqual(bk.get_local_version(ZDIR), "2.0.0")

    @unittest.skipUnless(HAS_REAL_VENDOR, "Real vendor zapret directory not present")
    def test_list_and_parse_all_strategies(self) -> None:
        strategies = bk.list_strategies(ZDIR)
        self.assertEqual(len(strategies), 24)
        self.assertIn("general.bat", strategies)
        self.assertIn("general (FAKE TLS AUTO ALT3).bat", strategies)
        self.assertEqual(bk.pick_default_strategy(strategies), "general (FAKE TLS AUTO ALT3).bat")
        self.assertEqual(bk.pick_default_strategy(["custom.bat", "general.bat"]), "general.bat")
        self.assertEqual(bk.pick_default_strategy(["custom.bat", "other.bat"]), "custom.bat")
        self.assertEqual(bk.pick_default_strategy([]), "")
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

    @unittest.skipUnless(HAS_REAL_VENDOR, "Real vendor zapret directory not present")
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

    @unittest.skipUnless(HAS_REAL_VENDOR, "Real vendor zapret directory not present")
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
        self.assertEqual(APP_VERSION, "3.1.1")

        quick = bk.select_benchmark_strategies(ZDIR, full=False)
        full = bk.select_benchmark_strategies(ZDIR, full=True)
        if HAS_REAL_VENDOR:
            self.assertEqual(len(quick), 10)
            self.assertEqual(len(full), 24)
        else:
            self.assertGreaterEqual(len(full), 1)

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
        self.assertIn(f"ZapretManager v{APP_VERSION} Report", report)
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
                        "browser_download_url": "https://github.com/NixonEs/ZapretManager/releases/download/v2.1.0/ZapretManager-v2.1.0-portable.zip",
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": "https://github.com/NixonEs/ZapretManager/releases/download/v2.1.0/SHA256SUMS.txt",
                    },
                ],
            },
            local_version="2.0.1",
        )
        self.assertTrue(rel.update_available)
        self.assertEqual(rel.remote_version, "2.1.0")
        self.assertTrue(rel.zip_url.endswith("ZapretManager-v2.1.0-portable.zip"))
        self.assertTrue(rel.sha256_url.endswith("SHA256SUMS.txt"))
        self.assertEqual(rel.zip_name, "ZapretManager-v2.1.0-portable.zip")

        rel_same = bk.parse_app_release_payload({"tag_name": "v2.0.1", "assets": []}, local_version="2.0.1")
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

            script = bk.generate_self_update_script()
            self.assertIn("$TargetPid", script)
            self.assertIn("-LiteralPath", script)
            self.assertIn("Start-Process", script)
            self.assertIn("-WindowStyle Normal", script)
            self.assertIn("'--wait-instance'", script)
            self.assertIn("Assert-NotReparsePoint", script)
            self.assertIn("$LogFile", script)
            cmd = bk.build_self_update_command(
                stage_ok / "apply_update.ps1", payload_dir, tmp_p / "app", 12345, stage_ok
            )
            self.assertEqual(Path(cmd[0]).name.lower(), "powershell.exe")
            self.assertTrue(os.path.isabs(cmd[0]))
            self.assertIn("12345", cmd)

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

    def test_v201_security_hardening(self) -> None:
        # 1. Trusted HTTPS allowlist
        self.assertTrue(bk.is_trusted_download_url("https://github.com/Flowseal/zapret-discord-youtube/releases/latest"))
        self.assertTrue(bk.is_trusted_download_url("https://objects.githubusercontent.com/github-production-release-asset/foo.zip"))
        self.assertTrue(bk.is_trusted_release_url("https://github.com/NixonEs/ZapretManager/releases/tag/v2.0.1"))
        for bad_url in (
            "http://github.com/NixonEs/ZapretManager",
            "https://example.invalid/evil.zip",
            "https://github.com.evil.com/payload.zip",
            "https://user:pass@github.com/NixonEs/ZapretManager",
            "",
        ):
            self.assertFalse(bk.is_trusted_download_url(bad_url), bad_url)
            self.assertFalse(bk.is_trusted_release_url(bad_url), bad_url)

        # 2. Untrusted release assets are dropped
        untrusted_rel = bk.parse_app_release_payload(
            {
                "tag_name": "v2.1.0",
                "html_url": "https://evil.example/tag",
                "assets": [
                    {"name": "ZapretManager-v2.1.0-portable.zip", "browser_download_url": "https://evil.example/a.zip"},
                    {"name": "SHA256SUMS.txt", "browser_download_url": "http://github.com/insecure.txt"},
                ],
            },
            local_version="2.0.1",
        )
        self.assertEqual(untrusted_rel.zip_url, "")
        self.assertEqual(untrusted_rel.sha256_url, "")
        self.assertTrue(untrusted_rel.release_url.startswith("https://github.com/"))

        # 3. SHA256SUMS parsing & verification
        sample = b"PK\x03\x04" + b"payload-data" * 100
        import hashlib

        digest = hashlib.sha256(sample).hexdigest()
        sums_txt = f"{'0' * 64}  other.zip\n{digest.upper()} *ZapretManager-v2.1.0-portable.zip\n"
        parsed = bk.parse_sha256sums(sums_txt, "ZapretManager-v2.1.0-portable.zip")
        self.assertEqual(parsed, digest)
        self.assertTrue(bk.verify_sha256_bytes(sample, parsed or ""))
        self.assertFalse(bk.verify_sha256_bytes(sample + b"!", parsed or ""))
        self.assertIsNone(bk.parse_sha256sums(sums_txt, "missing.zip"))

        # 4. Self-update fails closed without SHA256 or on hash mismatch without launching PowerShell
        rel_no_sha = bk.AppReleaseInfo(
            local_version="2.0.1",
            remote_version="2.1.0",
            update_available=True,
            release_url="https://github.com/NixonEs/ZapretManager/releases/tag/v2.1.0",
            zip_url="https://github.com/NixonEs/ZapretManager/releases/download/v2.1.0/ZapretManager-v2.1.0-portable.zip",
            sha256_url="",
            zip_name="ZapretManager-v2.1.0-portable.zip",
        )
        with mock.patch.object(bk.sys, "frozen", True, create=True), mock.patch.object(bk.subprocess, "Popen") as popen_mock:
            ok_no_sha, restart_no_sha, msg_no_sha = bk.download_and_launch_app_update(rel_no_sha)
            self.assertFalse(ok_no_sha)
            self.assertFalse(restart_no_sha)
            self.assertIn("SHA256SUMS", msg_no_sha)
            popen_mock.assert_not_called()

        rel_bad_sha = bk.AppReleaseInfo(
            local_version="2.0.1",
            remote_version="2.1.0",
            update_available=True,
            release_url="https://github.com/NixonEs/ZapretManager/releases/tag/v2.1.0",
            zip_url="https://github.com/NixonEs/ZapretManager/releases/download/v2.1.0/ZapretManager-v2.1.0-portable.zip",
            sha256_url="https://github.com/NixonEs/ZapretManager/releases/download/v2.1.0/SHA256SUMS.txt",
            zip_name="ZapretManager-v2.1.0-portable.zip",
        )
        wrong_sums = f"{'f' * 64}  ZapretManager-v2.1.0-portable.zip\n".encode("utf-8")
        with mock.patch.object(bk.sys, "frozen", True, create=True), mock.patch.object(
            bk, "_http_get_bytes", side_effect=[wrong_sums, sample]
        ), mock.patch.object(bk.subprocess, "Popen") as popen_mock:
            ok_bad_sha, restart_bad_sha, msg_bad_sha = bk.download_and_launch_app_update(rel_bad_sha)
            self.assertFalse(ok_bad_sha)
            self.assertFalse(restart_bad_sha)
            self.assertIn("SHA-256", msg_bad_sha)
            popen_mock.assert_not_called()

        # 4b. Valid self-update launches powershell.exe WITHOUT DETACHED_PROCESS and cwd == TEMP
        import io as _io

        good_buf = _io.BytesIO()
        with zipfile.ZipFile(good_buf, "w") as zf:
            zf.writestr("ZapretManager/ZapretManager.exe", b"MZ" + b"\x00" * 1200)
            zf.writestr("ZapretManager/_internal/base.pyd", b"pyd")
            zf.writestr("ZapretManager/README.txt", "ok")
        good_zip_bytes = good_buf.getvalue()
        good_sums = f"{hashlib.sha256(good_zip_bytes).hexdigest()}  ZapretManager-v2.1.0-portable.zip\n".encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp_app_dir, mock.patch.object(
            bk.sys, "frozen", True, create=True
        ), mock.patch.object(bk, "get_app_dir", return_value=Path(tmp_app_dir)), mock.patch.object(
            bk, "_http_get_bytes", side_effect=[good_sums, good_zip_bytes]
        ), mock.patch.object(bk.subprocess, "Popen") as popen_mock:
            ok_launch, restart_launch, _ = bk.download_and_launch_app_update(rel_bad_sha)
            self.assertTrue(ok_launch)
            self.assertTrue(restart_launch)
            popen_mock.assert_called_once()
            popen_kw = popen_mock.call_args.kwargs
            flags = popen_kw.get("creationflags", 0)
            self.assertEqual(flags & bk.DETACHED_PROCESS, 0)
            self.assertNotEqual(flags & bk.CREATE_NO_WINDOW, 0)
            self.assertEqual(Path(popen_kw["cwd"]).resolve(), Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve())
            popen_args = popen_mock.call_args[0][0]
            stage_created = Path(popen_args[popen_args.index("-StageDir") + 1])
            shutil.rmtree(stage_created, ignore_errors=True)

        # 5. Injection-free parameterized PowerShell self-updater
        hostile_dir = Path(r"C:\Temp\a & calc.exe %TEMP% [1] 'quote'")
        ps_body = bk.generate_self_update_script()
        self.assertNotIn("calc.exe", ps_body)
        ps_cmd = bk.build_self_update_command(
            Path("apply.ps1"), hostile_dir / "payload", hostile_dir, 999, hostile_dir / "stage"
        )
        self.assertIn(str(hostile_dir), ps_cmd)

        # 6. Strict hosts validation & protected domains denylist
        valid_h, rej_h = bk.validate_hosts_lines(
            "# comment\n"
            "162.159.138.232 discord.media\n"
            "0.0.0.0 youtube.com\n"
            "127.0.0.1 api.github.com\n"
            "185.15.16.17 sberbank.ru\n"
            "185.15.16.17 gosuslugi.ru\n"
            "not_an_ip foo.com\n"
            "192.168.1.1 bad$domain\n"
        )
        self.assertEqual(valid_h, ["162.159.138.232 discord.media"])
        self.assertEqual(len(rej_h), 6)

        # 7. Path traversal guards
        with self.assertRaises(ValueError):
            bk.parse_strategy_bat(ZDIR, "..\\service.bat")
        self.assertEqual(bk.read_list_file(ZDIR, "..\\service.bat"), "")
        ok_w, _ = bk.write_list_file(ZDIR, "..\\evil.txt", "test")
        self.assertFalse(ok_w)
        ok_f, _ = bk.replace_active_fake(ZDIR, "discord", "..\\winws2")
        self.assertFalse(ok_f)

        # 8. TG WS Proxy secret redaction, host validation, and admin de-elevation
        sec = "0123456789abcdef0123456789abcdef"
        with mock.patch.object(bk, "is_admin", return_value=False), mock.patch.object(
            tg.os, "startfile", return_value=None
        ):
            ok_tg, msg_tg = tg.open_in_telegram({"host": "127.0.0.1", "port": 1443, "secret": sec})
            self.assertTrue(ok_tg)
            self.assertNotIn(sec, msg_tg)
        with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
            tg, "_launch_unelevated", return_value=(True, "")
        ) as de_mock, mock.patch.object(tg.os, "startfile") as sf_mock:
            ok_tg_adm, msg_tg_adm = tg.open_in_telegram({"host": "127.0.0.1", "port": 1443, "secret": sec})
            self.assertTrue(ok_tg_adm)
            self.assertNotIn(sec, msg_tg_adm)
            de_mock.assert_called_once()
            sf_mock.assert_not_called()
        with tempfile.TemporaryDirectory() as tmp:
            bad_cfg = tg.default_tg_config()
            bad_cfg["host"] = "127.0.0.1&x=1"
            self.assertFalse(tg.save_tg_config(bad_cfg, Path(tmp) / "cfg.json")[0])
        self.assertTrue(tg.is_non_loopback_host("0.0.0.0"))
        self.assertFalse(tg.is_non_loopback_host("127.0.0.1"))

        # 9. ACL hardening invocation with universal SIDs (2-step without /T on step 1)
        with tempfile.TemporaryDirectory() as tmp:
            t_zap = Path(tmp)
            (t_zap / "bin").mkdir()
            (t_zap / "bin" / "winws2.exe").write_bytes(b"MZ")
            (t_zap / "lua").mkdir()
            (t_zap / "lua" / "test.lua").write_text("-- lua\n", encoding="utf-8")
            with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
                bk, "_run_cmd", return_value=(0, "ok", "")
            ) as run_mock:
                ok_acl, _ = bk.harden_service_directory_acl(str(t_zap), whole_dir=False)
                self.assertTrue(ok_acl)
                self.assertEqual(run_mock.call_count, 4)
                step1_bin = run_mock.call_args_list[0][0][0]
                self.assertEqual(Path(step1_bin[0]).name.lower(), "icacls.exe")
                self.assertTrue(os.path.isabs(step1_bin[0]))
                self.assertIn("*S-1-5-18:(OI)(CI)F", step1_bin)
                self.assertIn("*S-1-5-32-544:(OI)(CI)F", step1_bin)
                self.assertIn("*S-1-5-32-545:(OI)(CI)RX", step1_bin)
                self.assertNotIn("/T", step1_bin)

                step2_bin = run_mock.call_args_list[1][0][0]
                self.assertEqual(Path(step2_bin[0]).name.lower(), "icacls.exe")
                self.assertTrue(os.path.isabs(step2_bin[0]))
                self.assertTrue(step2_bin[1].endswith("*"))
                self.assertIn("/reset", step2_bin)
                self.assertIn("/T", step2_bin)
                self.assertIn("/C", step2_bin)
                self.assertIn("/Q", step2_bin)

        err_hint = bk._format_service_start_error(
            "Служба создана, но не запустилась",
            "[SC] StartService: Ошибка: 5: Отказано в доступе.",
        )
        self.assertIn("Ошибка 5", err_hint)
        self.assertIn("антивирусом", err_hint)

        # 10. get_active_fakes & repair_broken_service_file_acls stay resilient on unreadable files
        with tempfile.TemporaryDirectory() as tmp:
            t_zap = Path(tmp)
            bdir = t_zap / "bin"
            ldir = t_zap / "lua"
            bdir.mkdir()
            ldir.mkdir()
            (bdir / "winws2.exe").write_bytes(b"MZ")
            (bdir / "sample.bin").write_bytes(b"123")
            (bdir / "ACTIVE_DISCORD_UDP.bin").write_bytes(b"123")
            (bdir / "ACTIVE_GAME_UDP.bin").write_bytes(b"123")
            (ldir / "test.lua").write_text("-- lua\n", encoding="utf-8")

            with mock.patch.object(bk, "is_admin", return_value=False), mock.patch.object(
                bk, "_sha256_file", side_effect=PermissionError(13, "denied")
            ):
                fakes_res = bk.get_active_fakes(str(t_zap))
                self.assertEqual(fakes_res.current_discord, "(нет доступа)")
                self.assertEqual(fakes_res.current_game, "(нет доступа)")
                self.assertEqual(fakes_res.available_fakes, ["sample"])

            with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
                bk, "_is_file_readable", return_value=True
            ), mock.patch.object(bk, "harden_service_directory_acl") as hard_mock:
                repaired_no, _ = bk.repair_broken_service_file_acls(str(t_zap))
                self.assertFalse(repaired_no)
                hard_mock.assert_not_called()

            self.assertFalse(bk._is_system_service_dir(str(t_zap)))
            self.assertFalse(bk._is_system_service_dir(r"C:\Users\Test\Downloads\ZapretManager\zapret"))
            self.assertTrue(bk._is_system_service_dir(str(cfg_mod.SAFE_SYSTEM_ZAPRET_DIR)))

            with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
                bk, "_is_file_readable", return_value=False
            ), mock.patch.object(bk, "restore_inherited_directory_acl", return_value=(True, "restored")) as rest_mock:
                repaired_yes, rep_msg = bk.repair_broken_service_file_acls(str(t_zap))
                self.assertTrue(repaired_yes)
                self.assertEqual(rep_msg, "restored")
                rest_mock.assert_called_once_with(str(t_zap))

            with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
                bk, "_is_system_service_dir", return_value=True
            ), mock.patch.object(bk, "_is_file_readable", return_value=False), mock.patch.object(
                bk, "harden_service_directory_acl", return_value=(True, "fixed")
            ) as hard_mock:
                repaired_sys, sys_msg = bk.repair_broken_service_file_acls(str(t_zap))
                self.assertTrue(repaired_sys)
                self.assertEqual(sys_msg, "fixed")
                hard_mock.assert_called_once_with(str(t_zap), whole_dir=True)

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
            self.assertEqual(clamped.last_tab, 6)

    def test_v207_single_instance_guard(self) -> None:
        import json as _json
        import socket as _socket
        import threading as _threading
        from zapret_gui.single_instance import SingleInstanceGuard

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "inst.json"
            mtx_name = rf"Local\ZapretManager_Test_{os.getpid()}_{id(self)}"
            first = SingleInstanceGuard(mutex_name=mtx_name, state_file=state_file)
            second = SingleInstanceGuard(mutex_name=mtx_name, state_file=state_file)

            woke = _threading.Event()
            try:
                self.assertTrue(first.acquire())
                self.assertTrue(first.start_listener(woke.set))
                self.assertTrue(state_file.is_file())
                self.assertFalse(second.acquire())

                # Wrong token must NOT wake
                info = _json.loads(state_file.read_text(encoding="utf-8"))
                with _socket.create_connection(("127.0.0.1", int(info["port"])), timeout=1.0) as conn:
                    conn.sendall(b"WAKE wrongtoken\n")
                self.assertFalse(woke.wait(0.2))

                # Valid notify wakes first instance
                self.assertTrue(second.notify_existing(retries=2, delay=0.05))
                self.assertTrue(woke.wait(1.0))

                # Release allows second instance to acquire
                first.release()
                self.assertFalse(state_file.is_file())
                self.assertTrue(second.acquire())
                second.release()
            finally:
                first.release()
                second.release()

    def test_v210_local_metrics_and_strategy_history(self) -> None:
        from zapret_gui import metrics as mt

        self.assertEqual(mt.format_uptime(0), "—")
        self.assertEqual(mt.format_uptime(45), "45с")
        self.assertEqual(mt.format_uptime(725), "12м")
        self.assertEqual(mt.format_uptime(3 * 3600 + 14 * 60), "3ч 14м")
        self.assertEqual(mt.format_uptime(2 * 86400 + 5 * 3600), "2д 5ч")

        self.assertEqual(mt.parse_byte_size("512B"), 512)
        self.assertEqual(mt.parse_byte_size("10KB"), 10240)
        self.assertEqual(mt.parse_byte_size("1.5MB"), int(round(1.5 * 1024 * 1024)))
        self.assertIsNone(mt.parse_byte_size("invalid"))

        self.assertEqual(mt.format_speed(500), "500 B/s")
        self.assertEqual(mt.format_speed(2048), "2.0 KB/s")
        self.assertEqual(mt.format_speed(2 * 1024 * 1024), "2.00 MB/s")
        self.assertEqual(mt.compute_ws_share_pct(80, 20), 80.0)
        self.assertIsNone(mt.compute_ws_share_pct(0, 0))

        tracker = mt.TgTrafficTracker()
        self.assertEqual(tracker.update(1000, 2000, now=10.0), (0.0, 0.0, 0.0))
        up_s, dn_s, tot_s = tracker.update(3000, 6000, now=12.0)
        self.assertAlmostEqual(up_s, 1000.0)
        self.assertAlmostEqual(dn_s, 2000.0)
        self.assertAlmostEqual(tot_s, 3000.0)
        # Counter reset (e.g. proxy restarted) returns 0 safely
        self.assertEqual(tracker.update(100, 200, now=14.0), (0.0, 0.0, 0.0))

        hist = mt.MetricsHistory(max_points=3)
        hist.push("yt", 120.0)
        hist.push("yt", None)
        hist.push("yt", 100.0)
        hist.push("yt", 80.0)
        self.assertEqual(hist.values("yt"), [None, 100.0, 80.0])
        last_v, avg_v, min_v = hist.stats("yt")
        self.assertEqual(last_v, 80.0)
        self.assertEqual(avg_v, 90.0)
        self.assertEqual(min_v, 80.0)

        pm = mt.ProcessMetricsCollector().collect()
        self.assertIn("zapret", pm)
        self.assertIn("tg", pm)
        self.assertIsInstance(pm["zapret"], mt.ProcessMetrics)

        with tempfile.TemporaryDirectory() as tmp:
            hpath = Path(tmp) / "strategy_history.json"
            sample_res = [
                bk.StrategyBenchResult("general.bat", 4, 5, 220, "ok"),
                bk.StrategyBenchResult("general (FAKE TLS AUTO ALT3).bat", 5, 5, 110, "ok"),
                bk.StrategyBenchResult("general (ALT).bat", 5, 5, 150, "ok"),
                bk.StrategyBenchResult("general (EXP).bat", 1, 5, 400, "bad"),
            ]
            mt.record_strategy_benchmark(sample_res, path=hpath)
            mt.record_strategy_benchmark(
                [bk.StrategyBenchResult("general (FAKE TLS AUTO ALT3).bat", 5, 5, 90, "ok")],
                path=hpath,
            )
            loaded = mt.load_strategy_history(hpath)
            self.assertEqual(len(loaded), 4)
            summary = mt.summarize_strategy_history(loaded)
            self.assertEqual(summary[0]["bat_name"], "general (FAKE TLS AUTO ALT3).bat")
            self.assertEqual(summary[0]["runs"], 2)
            self.assertEqual(summary[0]["avg_ok_pct"], 100)
            self.assertEqual(summary[0]["avg_ms"], 100)
            self.assertEqual(summary[0]["best_ms"], 90)
            mt.clear_strategy_history(hpath)
            self.assertFalse(hpath.is_file())

            cfg_p = Path(tmp) / "cfg.json"
            c1 = cfg_mod.AppConfig(zapret_dir=ZDIR, live_metrics_enabled=False)
            cfg_mod.save_config(c1, cfg_p)
            c2 = cfg_mod.load_config(cfg_p)
            self.assertFalse(c2.live_metrics_enabled)

    def test_v211_critical_audit_fixes(self) -> None:
        import ctypes.wintypes as wintypes
        import subprocess
        from zapret_gui import single_instance as si

        # #3: Absolute System32 paths for elevated OS utilities
        for exe_name in ("sc.exe", "icacls.exe", "net", "netsh", "taskkill.exe", "curl.exe", "explorer.exe"):
            resolved = Path(bk._system_exe(exe_name))
            self.assertTrue(resolved.is_absolute(), exe_name)
            self.assertEqual(resolved.parent.name.lower(), "system32")
        ps_resolved = Path(bk._system_exe("powershell.exe"))
        self.assertTrue(ps_resolved.is_absolute())
        self.assertIn("windowspowershell", str(ps_resolved).lower())
        self.assertTrue(os.path.isabs(bk._resolve_cmd_args(["sc.exe", "query", "zapret"])[0]))

        # #8: Explicit 64-bit HANDLE types in SingleInstanceGuard
        k32 = si._kernel32()
        self.assertEqual(k32.CreateMutexW.restype, wintypes.HANDLE)
        self.assertEqual(k32.CreateMutexW.argtypes, [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR])
        self.assertEqual(k32.CloseHandle.argtypes, [wintypes.HANDLE])
        self.assertEqual(k32.CloseHandle.restype, wintypes.BOOL)

        # #1: SingleInstanceGuard defaults outside %TEMP% and rejects reparse points
        with mock.patch.object(si, "_is_admin_process", return_value=True):
            self.assertEqual(si._default_state_file(), cfg_mod.SAFE_RUN_DIR / "instance.json")
        with mock.patch.object(si, "_is_admin_process", return_value=False):
            non_adm = si._default_state_file()
            self.assertEqual(non_adm.name, "instance.json")
            self.assertEqual(non_adm.parent.name, "run")

        with tempfile.TemporaryDirectory() as tmp:
            fake_sf = Path(tmp) / "inst.json"
            guard = si.SingleInstanceGuard(state_file=fake_sf)
            with mock.patch.object(si, "_has_unsafe_reparse", return_value=True):
                guard.start_listener(lambda: None)
                self.assertFalse(fake_sf.exists())
                guard.release()

        # #2: install_service isolates portable zapret into ProgramData with whole_dir=True ACLs
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_zap = tmp_p / "portable_zapret"
            sys_zap = tmp_p / "ProgramData" / "Zapret2Manager" / "zapret"
            (src_zap / "bin").mkdir(parents=True)
            (src_zap / "lua").mkdir()
            (src_zap / "lists").mkdir()
            (src_zap / "utils").mkdir()
            (src_zap / "bin" / "winws2.exe").write_bytes(b"MZ")
            (src_zap / "service.bat").write_text('set "LOCAL_VERSION=2.0.0"\n', encoding="utf-8")
            (src_zap / "general.bat").write_text(
                'start "zapret: general" /min "%~dp0bin\\winws2.exe" --wf-tcp=443 ^\n--lua-init=@"%~dp0lua\\test.lua"\n',
                encoding="utf-8",
            )
            fake_winreg_key = mock.MagicMock()
            fake_winreg_key.__enter__ = mock.Mock(return_value=fake_winreg_key)
            fake_winreg_key.__exit__ = mock.Mock(return_value=False)

            state_seq = iter(["STOPPED", "RUNNING"])
            def _sc_query(name: str) -> str:
                return next(state_seq, "RUNNING")

            created_cmds: list[list[str]] = []
            def _fake_run(args: list[str], **_kw):
                created_cmds.append(args)
                return (0, "ok", "")

            with mock.patch.object(bk, "SAFE_SYSTEM_ZAPRET_DIR", sys_zap), mock.patch.object(
                bk, "SAFE_PROGRAM_DATA_DIR", sys_zap.parent
            ), mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
                bk, "_ensure_admin_private_dir", side_effect=lambda p, **_kw: p.mkdir(parents=True, exist_ok=True) or p
            ), mock.patch.object(
                bk, "harden_service_directory_acl", return_value=(True, "ok")
            ) as acl_mock, mock.patch.object(
                bk, "_is_system_service_dir", side_effect=lambda d: str(sys_zap.resolve()).lower() in str(Path(d).resolve()).lower()
            ), mock.patch.object(
                bk, "_run_cmd", side_effect=_fake_run
            ), mock.patch.object(
                bk, "query_service_state", side_effect=_sc_query
            ), mock.patch.object(
                bk, "get_winws_pids", return_value=[]
            ), mock.patch.object(
                bk.winreg, "CreateKey", return_value=fake_winreg_key
            ), mock.patch.object(bk.winreg, "SetValueEx"):
                ok_inst, msg_inst = bk.install_service(str(src_zap), "general.bat")
                self.assertTrue(ok_inst, msg_inst)
                acl_mock.assert_called_once_with(str(sys_zap.resolve()), whole_dir=True)
                create_call = next(c for c in created_cmds if len(c) > 2 and c[1] == "create")
                bin_arg = create_call[create_call.index("binPath=") + 1]
                self.assertIn(str(sys_zap.resolve()), bin_arg)
                self.assertNotIn(str(src_zap.resolve()), bin_arg)

        # #4: start_tg_proxy de-elevates when admin; detect_tg_proxy_exe ignores Downloads
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "TgWsProxy_windows.exe"
            fake_exe.write_bytes(b"MZ")
            with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
                tg, "get_tg_pids", side_effect=[[], [(4321, str(fake_exe))]]
            ), mock.patch.object(
                tg, "_launch_unelevated", return_value=(True, "")
            ) as de_mock, mock.patch.object(tg.subprocess, "Popen") as popen_mock, mock.patch.object(
                tg, "check_port_listening", side_effect=[False, True]
            ), mock.patch.object(tg, "TG_CONFIG_FILE", Path(tmp) / "tg.json"), mock.patch.object(
                tg, "TG_APPDATA_DIR", Path(tmp)
            ):
                (Path(tmp) / "tg.json").write_text('{"host":"127.0.0.1","port":1443}', encoding="utf-8")
                ok_start, _ = tg.start_tg_proxy(str(fake_exe))
                self.assertTrue(ok_start)
                de_mock.assert_called_once()
                popen_mock.assert_not_called()

        with tempfile.TemporaryDirectory() as fake_home:
            dl_dir = Path(fake_home) / "Downloads"
            dl_dir.mkdir()
            (dl_dir / "TgWsProxy_windows.exe").write_bytes(b"MZ")
            with mock.patch.object(cfg_mod, "get_bundled_tg_proxy_exe", return_value=None), mock.patch.object(
                cfg_mod, "get_app_dir", return_value=Path(fake_home) / "no_app"
            ), mock.patch.object(cfg_mod.Path, "home", return_value=Path(fake_home)), mock.patch.object(
                cfg_mod.winreg, "OpenKey", side_effect=FileNotFoundError()
            ):
                self.assertEqual(cfg_mod.detect_tg_proxy_exe(), "")

        # #7: Real PowerShell SELF_UPDATE_PS1_SCRIPT preserves & restores backup on copy failure
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            app_dir = tmp_p / "app"
            stage_dir = tmp_p / "stage"
            payload_dir = stage_dir / "payload"
            logs_dir = tmp_p / "logs"
            (app_dir / "_internal").mkdir(parents=True)
            (app_dir / "_internal" / "old.txt").write_text("OLD_INTERNAL", encoding="utf-8")
            (app_dir / "ZapretManager.exe").write_bytes(b"OLD_EXE")
            (payload_dir / "_internal").mkdir(parents=True)
            (payload_dir / "_internal" / "new.txt").write_text("NEW_INTERNAL", encoding="utf-8")
            # Intentionally omit payload_dir/ZapretManager.exe to trigger failure after _internal copy
            script_p = stage_dir / "apply.ps1"
            script_p.write_text(bk.generate_self_update_script(), encoding="utf-8-sig")
            log_p = logs_dir / "upd.log"
            cmd = bk.build_self_update_command(
                script_p, payload_dir, app_dir, 999999, stage_dir, log_file=log_p
            )
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue((app_dir / "_internal" / "old.txt").is_file())
            self.assertFalse((app_dir / "_internal" / "new.txt").exists())
            self.assertEqual((app_dir / "ZapretManager.exe").read_bytes(), b"OLD_EXE")
            self.assertFalse((app_dir / "_internal.upd_bak").exists())

        # #9: SCM 1072 retry & pause_service failure reporting & apply_zapret_archive locked-file rollback
        retry_calls: list[list[str]] = []
        create_attempts = {"n": 0}
        def _run_retry(args: list[str], **_kw):
            retry_calls.append(args)
            if len(args) > 1 and args[1] == "create":
                create_attempts["n"] += 1
                if create_attempts["n"] < 3:
                    return (1072, "", "marked for deletion")
            return (0, "ok", "")

        with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
            bk, "validate_zapret_dir", return_value=True
        ), mock.patch.object(bk, "_is_system_service_dir", return_value=True), mock.patch.object(
            bk, "harden_service_directory_acl", return_value=(True, "ok")
        ), mock.patch.object(bk, "parse_strategy_bat", return_value="--wf-tcp=443"), mock.patch.object(
            bk, "enable_tcp_timestamps", return_value=(True, "ok")
        ), mock.patch.object(
            bk, "query_service_state", side_effect=["STOPPED", "NOT_INSTALLED", "RUNNING"]
        ), mock.patch.object(bk, "get_winws_pids", return_value=[]), mock.patch.object(
            bk, "_run_cmd", side_effect=_run_retry
        ), mock.patch.object(bk.time, "sleep"), mock.patch.object(
            bk.winreg, "CreateKey"
        ) as ck_mock, mock.patch.object(bk.winreg, "SetValueEx"):
            ck_mock.return_value.__enter__ = mock.Mock(return_value=ck_mock.return_value)
            ck_mock.return_value.__exit__ = mock.Mock(return_value=False)
            ok_ret, msg_ret = bk.install_service(ZDIR, "general.bat")
            self.assertTrue(ok_ret, msg_ret)
            self.assertEqual(create_attempts["n"], 3)

        with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
            bk, "query_service_state", return_value="STOP_PENDING"
        ), mock.patch.object(bk, "get_winws_pids", return_value=[111]), mock.patch.object(
            bk, "_run_cmd", return_value=(0, "", "")
        ), mock.patch.object(bk.time, "sleep"):
            ok_pause, msg_pause = bk.pause_service()
            self.assertFalse(ok_pause)
            self.assertIn("STOP_PENDING", msg_pause)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            t_zap = tmp_p / "zap"
            for sub in ("bin", "lua", "lists", "utils"):
                (t_zap / sub).mkdir(parents=True)
            (t_zap / "service.bat").write_text('set "LOCAL_VERSION=2.0.0"\n', encoding="utf-8")
            (t_zap / "general.bat").write_text("old_bat", encoding="utf-8")
            (t_zap / "bin" / "winws2.exe").write_bytes(b"OLD_BIN")
            (t_zap / "bin" / "WinDivert64.sys").write_bytes(b"SYS")
            upd_zip = tmp_p / "upd.zip"
            with zipfile.ZipFile(upd_zip, "w") as zf:
                zf.writestr("service.bat", 'set "LOCAL_VERSION=2.0.1"\n')
                zf.writestr("general.bat", "new_bat")
                zf.writestr("bin/winws2.exe", b"NEW_BIN")
                zf.writestr("lists/list-general.txt", "youtube.com\n")
            real_copytree = shutil.copytree
            def _ct_side(src, dst, *args, **kwargs):
                if "rollback" not in str(dst):
                    raise PermissionError("locked")
                return real_copytree(src, dst, *args, **kwargs)

            with mock.patch.object(bk.shutil, "copytree", side_effect=_ct_side), mock.patch.object(
                bk, "_restore_tree_best_effort", wraps=bk._restore_tree_best_effort
            ) as rb_mock:
                ok_rb, msg_rb = bk.apply_zapret_archive(str(t_zap), upd_zip, manage_service=False)
                self.assertFalse(ok_rb)
                self.assertIn("откат", msg_rb)
                rb_mock.assert_called_once()
                self.assertEqual((t_zap / "bin" / "winws2.exe").read_bytes(), b"OLD_BIN")

        # #5 & #6: UI MainWindow closeEvent & AutoStrategyDialog QThread rejection hooks
        ui_src = (ROOT / "src" / "zapret_gui" / "ui_main.py").read_text(encoding="utf-8")
        dlg_src = (ROOT / "src" / "zapret_gui" / "ui_dialogs.py").read_text(encoding="utf-8")
        self.assertIn("def reject(self)", dlg_src)
        self.assertIn("def _stop_worker_safely(", dlg_src)
        self.assertIn("self._quit_app()", ui_src)

    def test_v212_hotfix_tg_unelevated_and_sync(self) -> None:
        # 1. start_tg_proxy passes creation_flags WITHOUT DETACHED_PROCESS to _launch_unelevated
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "TgWsProxy_windows.exe"
            fake_exe.write_bytes(b"MZ")
            with mock.patch.object(bk, "is_admin", return_value=True), mock.patch.object(
                tg, "get_tg_pids", side_effect=[[], [(4321, str(fake_exe))]]
            ), mock.patch.object(
                tg, "_launch_unelevated", return_value=(True, "")
            ) as de_mock, mock.patch.object(
                tg, "check_port_listening", side_effect=[False, True]
            ), mock.patch.object(tg, "TG_CONFIG_FILE", Path(tmp) / "tg.json"), mock.patch.object(
                tg, "TG_APPDATA_DIR", Path(tmp)
            ):
                (Path(tmp) / "tg.json").write_text('{"host":"127.0.0.1","port":1443}', encoding="utf-8")
                ok_s, _ = tg.start_tg_proxy(str(fake_exe))
                self.assertTrue(ok_s)
                c_flags = de_mock.call_args.kwargs.get("creation_flags", 0)
                self.assertEqual(c_flags & tg.DETACHED_PROCESS, 0)
                self.assertNotEqual(c_flags & tg.CREATE_NEW_PROCESS_GROUP, 0)

        # 2. Live Win32 check: _launch_unelevated strips DETACHED_PROCESS so CreateProcessWithTokenW never fails with 87
        ok_live, err_live = tg._launch_unelevated(
            r"C:\Windows\System32\where.exe",
            cmd_line="where.exe notepad",
            creation_flags=tg.DETACHED_PROCESS | tg.CREATE_NEW_PROCESS_GROUP,
        )
        if not ok_live:
            self.assertNotIn("error=87", err_live)

        # 3. _copy_tree_skip_identical skips identical files and updates changed files
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            src_d = tmp_p / "src"
            dst_d = tmp_p / "dst"
            src_d.mkdir()
            dst_d.mkdir()
            (src_d / "same.sys").write_bytes(b"SAME_BYTES")
            (dst_d / "same.sys").write_bytes(b"SAME_BYTES")
            (src_d / "diff.txt").write_text("NEW", encoding="utf-8")
            (dst_d / "diff.txt").write_text("OLD", encoding="utf-8")
            copied: list[str] = []
            real_copy2 = shutil.copy2
            def _track_copy(s, d, *a, **kw):
                copied.append(Path(s).name)
                return real_copy2(s, d, *a, **kw)
            with mock.patch.object(bk.shutil, "copy2", side_effect=_track_copy):
                bk._copy_tree_skip_identical(src_d, dst_d)
            self.assertEqual(copied, ["diff.txt"])
            self.assertEqual((dst_d / "diff.txt").read_text(encoding="utf-8"), "NEW")

    def test_v220_remaining_audit_fixes(self) -> None:
        import json
        import urllib.error
        import urllib.request

        # 1. minimize_to_tray default False, non-dict JSON handling, and atomic save_config
        self.assertFalse(cfg_mod.AppConfig().minimize_to_tray)
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "app_config.json"
            cfg_file.write_text('["not", "a", "dict"]', encoding="utf-8")
            with mock.patch.object(cfg_mod, "detect_zapret_dir", return_value=ZDIR), mock.patch.object(
                cfg_mod, "detect_tg_proxy_exe", return_value=""
            ):
                loaded_list = cfg_mod.load_config(cfg_file)
            self.assertFalse(loaded_list.minimize_to_tray)

            cfg_file.write_text('"just-a-string"', encoding="utf-8")
            with mock.patch.object(cfg_mod, "detect_zapret_dir", return_value=ZDIR), mock.patch.object(
                cfg_mod, "detect_tg_proxy_exe", return_value=""
            ):
                loaded_str = cfg_mod.load_config(cfg_file)
            self.assertFalse(loaded_str.minimize_to_tray)

            loaded_str.last_tab = 2
            cfg_mod.save_config(loaded_str, cfg_file)
            saved_data = json.loads(cfg_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_data["last_tab"], 2)
            self.assertFalse(saved_data["minimize_to_tray"])
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

        # 2. repo_prefix URL pinning & _TrustedRedirectHandler rejection
        self.assertTrue(
            bk.is_trusted_download_url(
                "https://github.com/NixonEs/ZapretManager/releases/download/v2.2.0/a.zip",
                repo_prefix="NixonEs/ZapretManager",
            )
        )
        self.assertFalse(
            bk.is_trusted_download_url(
                "https://github.com/OtherUser/OtherRepo/releases/download/v1.0/a.zip",
                repo_prefix="NixonEs/ZapretManager",
            )
        )
        self.assertFalse(
            bk.is_trusted_download_url(
                "https://api.github.com/repos/OtherUser/OtherRepo/releases/latest",
                repo_prefix="NixonEs/ZapretManager",
            )
        )
        self.assertTrue(
            bk.is_trusted_download_url(
                "https://objects.githubusercontent.com/github-production-release-asset/12345",
                repo_prefix="NixonEs/ZapretManager",
            )
        )

        handler = bk._TrustedRedirectHandler()
        req = urllib.request.Request("https://github.com/NixonEs/ZapretManager/releases/download/v2.2.0/a.zip")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/payload.zip")

        # 3. get_latest_release_info remote_ver validation + sha256 extraction + mismatch rejection
        with tempfile.TemporaryDirectory() as tmp:
            t_zap = _create_synthetic_zapret(Path(tmp))
            with mock.patch.object(bk, "_http_get_bytes", return_value=b"../evil"):
                bad_rel = bk.get_latest_release_info(str(t_zap))
            self.assertIn("корректный номер версии", bad_rel.error)

            expected_digest = "a" * 64
            api_payload = json.dumps(
                {
                    "tag_name": "2.0.5",
                    "html_url": "https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.5",
                    "body": "Release notes",
                    "assets": [
                        {
                            "name": "zapret-discord-youtube-2.0.5.zip",
                            "browser_download_url": "https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.5/zapret-discord-youtube-2.0.5.zip",
                            "digest": f"sha256:{expected_digest}",
                        }
                    ],
                }
            ).encode("utf-8")
            with mock.patch.object(bk, "_http_get_bytes", side_effect=[b"2.0.5", api_payload]):
                good_rel = bk.get_latest_release_info(str(t_zap))
            self.assertEqual(good_rel.sha256, expected_digest)
            self.assertTrue(good_rel.update_available)

            with mock.patch.object(bk, "_http_get_bytes", return_value=b"PK\x03\x04" + b"\x00" * 2048):
                ok_upd, msg_upd = bk.download_and_update_zapret(str(t_zap), good_rel)
            self.assertFalse(ok_upd)
            self.assertIn("SHA-256", msg_upd)

        # 4. TG proxy sha256 extraction, mismatch rejection & target filename guard
        tg_api_payload = json.dumps(
            {
                "tag_name": "v1.13.0",
                "html_url": "https://github.com/Flowseal/tg-ws-proxy/releases/tag/v1.13.0",
                "assets": [
                    {
                        "name": "TgWsProxy_windows.exe",
                        "browser_download_url": "https://github.com/Flowseal/tg-ws-proxy/releases/download/v1.13.0/TgWsProxy_windows.exe",
                        "digest": f"sha256:{'b' * 64}",
                    }
                ],
            }
        ).encode("utf-8")
        with mock.patch.object(tg, "get_tg_local_version", return_value="1.12.0"), mock.patch.object(
            bk, "_http_get_bytes", return_value=tg_api_payload
        ):
            tg_rel = tg.get_latest_tg_release("TgWsProxy_windows.exe")
        self.assertEqual(tg_rel.sha256, "b" * 64)
        self.assertTrue(tg_rel.update_available)

        with tempfile.TemporaryDirectory() as tmp:
            bad_name_target = Path(tmp) / "evil.exe"
            ok_name, msg_name = tg.download_and_update_tg_proxy(str(bad_name_target), tg_rel)
            self.assertFalse(ok_name)
            self.assertIn("TgWsProxy_windows.exe", msg_name)

            good_name_target = Path(tmp) / "TgWsProxy_windows.exe"
            fake_pe = b"MZ" + b"\x00" * (1024 * 1024 + 64)
            with mock.patch.object(bk, "_http_get_bytes", return_value=fake_pe):
                ok_sha, msg_sha = tg.download_and_update_tg_proxy(str(good_name_target), tg_rel)
            self.assertFalse(ok_sha)
            self.assertIn("SHA-256", msg_sha)

        # 5. validate_hosts_lines rejects private IPs & apply_hosts_missing_lines non-clobbering/missing file
        valid_p, rej_p = bk.validate_hosts_lines(
            "192.168.1.1 example.com\n"
            "10.0.0.1 example.com\n"
            "172.16.0.1 example.com\n"
            "162.159.138.232 discord.media\n"
        )
        self.assertEqual(valid_p, ["162.159.138.232 discord.media"])
        self.assertEqual(len(rej_p), 3)

        with tempfile.TemporaryDirectory() as tmp:
            sys_root = Path(tmp)
            etc_dir = sys_root / "System32" / "drivers" / "etc"
            hosts_file = etc_dir / "hosts"
            backup_file = etc_dir / "hosts.zapret-backup"
            with mock.patch.dict(os.environ, {"SystemRoot": str(sys_root)}), mock.patch.object(
                bk, "is_admin", return_value=True
            ):
                # Missing hosts file -> creates parent & writes cleanly without crashing
                ok_h1, _ = bk.apply_hosts_missing_lines("162.159.138.232 discord.media\n")
                self.assertTrue(ok_h1)
                self.assertTrue(hosts_file.is_file())
                self.assertFalse(backup_file.exists())

                # First update with existing hosts -> creates backup once
                ok_h2, _ = bk.apply_hosts_missing_lines("162.159.138.233 gateway.discord.gg\n")
                self.assertTrue(ok_h2)
                self.assertTrue(backup_file.is_file())
                original_backup_text = backup_file.read_text(encoding="utf-8")

                # Second update -> does NOT overwrite existing backup
                ok_h3, _ = bk.apply_hosts_missing_lines("162.159.138.234 cdn.discordapp.com\n")
                self.assertTrue(ok_h3)
                self.assertEqual(backup_file.read_text(encoding="utf-8"), original_backup_text)

        # 6. Corrupt JSON & bad field types resilience in metrics.py and tg_proxy.py
        with tempfile.TemporaryDirectory() as tmp:
            hist_path = Path(tmp) / "history.json"
            hist_path.write_text('{"not": "a list"}', encoding="utf-8")
            self.assertEqual(mt.load_strategy_history(hist_path), [])
            mt.record_strategy_benchmark(
                [bk.StrategyBenchResult("general.bat", 4, 5, 120, "")],
                path=hist_path,
            )
            recorded = mt.load_strategy_history(hist_path)
            self.assertEqual(len(recorded), 1)
            self.assertEqual(recorded[0]["avg_ms"], 120)

            summary = mt.summarize_strategy_history(
                [{"bat_name": "general.bat", "ok_count": "bad", "total_count": "oops", "avg_ms": "NaN"}]
            )
            self.assertEqual(len(summary), 1)
            self.assertEqual(summary[0]["avg_ok_pct"], 0)
            self.assertEqual(summary[0]["avg_ms"], 0)

            tg_cfg_file = Path(tmp) / "tg_cfg.json"
            tg_cfg_file.write_text('{"port": "abc", "buf_kb": "bad", "dc_ip": "not-list"}', encoding="utf-8")
            tcfg = tg.load_tg_config(tg_cfg_file)
            self.assertEqual(tcfg["port"], 1443)
            self.assertEqual(tcfg["buf_kb"], 256)
            url = tg.build_tg_proxy_url({"host": "127.0.0.1", "port": "bad", "secret": "ab" * 16})
            self.assertIn("port=1443", url)
            with mock.patch.object(tg, "get_tg_pids", return_value=[]), mock.patch.object(
                tg, "load_tg_config", return_value=tcfg
            ):
                st_tg = tg.get_tg_status("")
            self.assertEqual(st_tg.port, 1443)

        # 7. check_service_acl_risky strict allowlist (catches user ACE & CREATOR OWNER, allows clean SYSTEM/Admins)
        with tempfile.TemporaryDirectory() as tmp:
            fake_z = _create_synthetic_zapret(Path(tmp))
            bin_resolved = str((fake_z / "bin").resolve())
            clean_out = (
                f"{bin_resolved} NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\n"
                "                          BUILTIN\\Administrators:(OI)(CI)(F)\n"
                "                          NT SERVICE\\TrustedInstaller:(OI)(CI)(F)\n"
                "                          BUILTIN\\Users:(OI)(CI)(RX)\n"
            )
            with mock.patch.object(bk, "_run_cmd", return_value=(0, clean_out, "")):
                risky_c, _ = bk.check_service_acl_risky(str(fake_z))
            self.assertFalse(risky_c)

            user_ace_out = clean_out + "                          DESKTOP\\Alice:(OI)(CI)(F)\n"
            with mock.patch.object(bk, "_run_cmd", return_value=(0, user_ace_out, "")):
                risky_u, msg_u = bk.check_service_acl_risky(str(fake_z))
            self.assertTrue(risky_u)
            self.assertIn("DESKTOP\\Alice", msg_u)

            creator_out = clean_out + "                          CREATOR OWNER:(OI)(CI)(IO)(F)\n"
            with mock.patch.object(bk, "_run_cmd", return_value=(0, creator_out, "")):
                risky_co, _ = bk.check_service_acl_risky(str(fake_z))
            self.assertTrue(risky_co)

        # 8. start_tg_proxy port conflict & stop_tg_proxy psutil.wait_procs
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "TgWsProxy_windows.exe"
            fake_exe.write_bytes(b"MZ")
            with mock.patch.object(tg, "get_tg_pids", return_value=[]), mock.patch.object(
                tg, "load_tg_config", return_value={"host": "127.0.0.1", "port": 1443}
            ), mock.patch.object(
                tg, "check_port_listening", return_value=True
            ), mock.patch.object(
                tg.subprocess, "Popen"
            ) as popen_mock:
                ok_port, msg_port = tg.start_tg_proxy(str(fake_exe))
            self.assertFalse(ok_port)
            self.assertIn("занят", msg_port)
            popen_mock.assert_not_called()

        fake_proc = mock.MagicMock()
        with mock.patch.object(tg, "get_tg_pids", side_effect=[[(1234, "tg.exe")], []]), mock.patch.object(
            tg.psutil, "Process", return_value=fake_proc
        ), mock.patch.object(tg.psutil, "wait_procs", side_effect=[([], [fake_proc]), ([fake_proc], [])]) as wp_mock:
            ok_stop, _ = tg.stop_tg_proxy()
        self.assertTrue(ok_stop)
        fake_proc.kill.assert_called_once()
        self.assertEqual(wp_mock.call_count, 2)

        # 9. apply_zapret_archive preserves loaded IPSet mode when new archive ships none (203.0.113.113/32)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            t_zap = _create_synthetic_zapret(tmp_p)
            (t_zap / "lists" / "ipset-all.txt").write_text("1.2.3.4/24\n5.6.7.8/24\n", encoding="utf-8")
            (t_zap / "lists" / "ipset-all.txt.backup").write_text("1.2.3.4/24\n5.6.7.8/24\n", encoding="utf-8")
            upd_zip = tmp_p / "upd_ipset.zip"
            with zipfile.ZipFile(upd_zip, "w") as zf:
                zf.writestr("service.bat", 'set "LOCAL_VERSION=2.0.1"\n')
                zf.writestr("general.bat", '"%BIN%winws2.exe" --new\n')
                zf.writestr("bin/winws2.exe", b"MZ_NEW")
                zf.writestr("lists/list-general.txt", "youtube.com\n")
                zf.writestr("lists/ipset-all.txt", "203.0.113.113/32\n")
                zf.writestr("lists/ipset-all.txt.backup", "9.9.9.9/24\n")
            ok_ip, msg_ip = bk.apply_zapret_archive(str(t_zap), upd_zip, manage_service=False)
            self.assertTrue(ok_ip, msg_ip)
            self.assertEqual(bk.get_ipset_info(str(t_zap))[0], "loaded")
            self.assertEqual((t_zap / "lists" / "ipset-all.txt").read_text(encoding="utf-8"), "9.9.9.9/24\n")

            upd_zip_nobak = tmp_p / "upd_ipset_nobak.zip"
            with zipfile.ZipFile(upd_zip_nobak, "w") as zf:
                zf.writestr("service.bat", 'set "LOCAL_VERSION=2.0.2"\n')
                zf.writestr("general.bat", '"%BIN%winws2.exe" --new\n')
                zf.writestr("bin/winws2.exe", b"MZ_NEW2")
                zf.writestr("lists/list-general.txt", "youtube.com\n")
                zf.writestr("lists/ipset-all.txt", "203.0.113.113/32\n")
            ok_ip2, msg_ip2 = bk.apply_zapret_archive(str(t_zap), upd_zip_nobak, manage_service=False)
            self.assertTrue(ok_ip2, msg_ip2)
            self.assertEqual(bk.get_ipset_info(str(t_zap))[0], "loaded")
            self.assertEqual((t_zap / "lists" / "ipset-all.txt").read_text(encoding="utf-8"), "9.9.9.9/24\n")

        # 10. scan_browser_domains closes SQLite connection and unlinks temp file on DatabaseError
        with tempfile.TemporaryDirectory() as tmp:
            local_app = Path(tmp) / "LocalApp"
            chrome_dir = local_app / "Google" / "Chrome" / "User Data" / "Default"
            chrome_dir.mkdir(parents=True)
            hist_db = chrome_dir / "History"
            hist_db.write_bytes(b"corrupt")
            fake_conn = mock.MagicMock()
            fake_conn.execute.side_effect = sqlite3.DatabaseError("locked/corrupt")
            temp_paths: list[str] = []
            orig_ntf = bk.tempfile.NamedTemporaryFile

            def _track_ntf(*args, **kwargs):
                f = orig_ntf(*args, **kwargs)
                temp_paths.append(f.name)
                return f

            with mock.patch.dict(
                os.environ, {"LOCALAPPDATA": str(local_app), "APPDATA": str(Path(tmp) / "Roaming")}
            ), mock.patch.object(bk.sqlite3, "connect", return_value=fake_conn), mock.patch.object(
                bk.tempfile, "NamedTemporaryFile", side_effect=_track_ntf
            ):
                ru_b, other_b, seen_b = bk.scan_browser_domains(ZDIR)
            self.assertEqual((ru_b, other_b), ([], []))
            self.assertEqual(seen_b, ["Chrome"])
            fake_conn.close.assert_called_once()
            self.assertTrue(temp_paths)
            self.assertFalse(Path(temp_paths[0]).exists())

        # 11. TgTrafficTracker unchanged polls preserve speed without 0 B/s flicker or delta spike
        tracker = mt.TgTrafficTracker()
        self.assertEqual(tracker.update(1000, 2000, now=10.0), (0.0, 0.0, 0.0))
        up1, dn1, tot1 = tracker.update(2000, 4000, now=20.0)
        self.assertAlmostEqual(up1, 100.0)
        self.assertAlmostEqual(dn1, 200.0)
        self.assertAlmostEqual(tot1, 300.0)
        # Unchanged poll 2s later preserves previous rate
        self.assertEqual(tracker.update(2000, 4000, now=22.0), (up1, dn1, tot1))
        # Next flush 10s after prev_ts uses full 10s dt, not 2s
        up2, dn2, tot2 = tracker.update(3000, 6000, now=30.0)
        self.assertAlmostEqual(up2, 100.0)
        self.assertAlmostEqual(dn2, 200.0)
        # Stale >35s decays to 0
        self.assertEqual(tracker.update(3000, 6000, now=66.0), (0.0, 0.0, 0.0))

        # 12. parse_strategy_bat trailing whitespace after '^' and case-insensitive %VAR%
        with tempfile.TemporaryDirectory() as tmp:
            sdir = _create_synthetic_zapret(Path(tmp))
            (sdir / "space_caret.bat").write_text(
                'start "zapret: test" /min "%bin%winws2.exe" --wf-tcp=443 --blob=foo:@"%bin%foo.bin" ^   \n'
                '  --hostlist="%lists%list-general.txt" --lua-init=@"%lua%lib.lua"\n',
                encoding="utf-8",
            )
            parsed_sc = bk.parse_strategy_bat(str(sdir), "space_caret.bat")
            self.assertNotIn("^", parsed_sc)
            self.assertNotIn("%bin%", parsed_sc)
            self.assertNotIn("%lists%", parsed_sc)
            self.assertNotIn("%lua%", parsed_sc)
            self.assertIn("--hostlist=", parsed_sc)

        # 13. run_diagnostics OneDrive forward-slash/case-insensitive detection
        with mock.patch.dict(os.environ, {"OneDrive": r"C:\Users\Demo\OneDrive"}), mock.patch.object(
            bk, "query_service_state", return_value="RUNNING"
        ), mock.patch.object(bk, "_run_cmd", return_value=(0, "Receive Window\nTimestamps : enabled", "")), mock.patch.object(
            bk, "check_hosts_status", return_value=(True, "ok", "")
        ):
            od_items = bk.run_diagnostics("c:/users/demo/onedrive/Zapret")
        od_item = next(d for d in od_items if d.key == "onedrive")
        self.assertEqual(od_item.status, "error")

        # 14. SparklineWidget headless QPixmap rendering with NaN, flat non-zero, and 1-point segment
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtGui import QPixmap
        from PySide6.QtWidgets import QApplication
        from zapret_gui.widgets import SparklineWidget

        app = QApplication.instance() or QApplication([])
        _ = app
        for series in ([float("nan"), 5.0, 5.0, float("inf"), 5.0], [None, 42.0, None], []):
            w = SparklineWidget(32, "#10B981")
            w.resize(120, 32)
            w.set_values(series)
            pix = QPixmap(w.size())
            w.render(pix)
            self.assertFalse(pix.isNull())

    def test_v221_mainwindow_headless_startup(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from zapret_gui import interface_text as it_mod
        from zapret_gui import theme as theme_mod
        from zapret_gui import ui_main as ui_mod
        from zapret_gui import vpn_page as vp_mod

        app = QApplication.instance() or QApplication([])
        _ = app
        fake_cfg = cfg_mod.AppConfig(
            zapret_dir=ZDIR,
            auto_check_updates=False,
            live_metrics_enabled=False,
            minimize_to_tray=False,
        )
        with tempfile.TemporaryDirectory() as tmp:
            vpn_tmp = Path(tmp) / "vpn"
            with mock.patch.object(ui_mod, "load_config", return_value=fake_cfg), mock.patch.object(
                ui_mod, "save_config", return_value=None
            ), mock.patch.object(ui_mod.MainWindow, "refresh_all", return_value=None), mock.patch.object(
                vp_mod, "DATA", vpn_tmp
            ), mock.patch.object(
                vp_mod, "STORE", vpn_tmp / "profiles.json"
            ), mock.patch.object(
                vp_mod, "LEGACY_DATA", Path(tmp) / "no_legacy"
            ):
                win = ui_mod.MainWindow()
                try:
                    self.assertTrue(callable(win._refresh_tg_log))
                    self.assertTrue(hasattr(win, "vpn_page"))
                    self.assertEqual(win._vpn_tab_index, 6)
                    for idx in range(7):
                        win._switch_page(idx)
                    for th in ("dark", "oled", "indigo", "plum"):
                        qss = theme_mod.interface_stylesheet(th)
                        self.assertGreater(len(qss), 100)
                    for lang in ("en", "tt", "ru"):
                        app.setProperty("interface_language", lang)
                        it_mod.translate_widgets(win, lang)
                    win._timer.stop()
                    win._pulse_timer.stop()
                    if getattr(win, "tray", None) is not None:
                        win.tray.hide()
                finally:
                    win._force_quit = True
                    win.close()
                    win.deleteLater()
                    app.processEvents()

    def test_v300_vpn_themes_i18n_and_hardening(self) -> None:
        import base64
        import hashlib
        import io
        import json
        import urllib.error
        import urllib.request

        from zapret_gui import network_diagnostics as nd_mod
        from zapret_gui import vpn_config as vc_mod
        from zapret_gui import vpn_page as vp_mod

        # 1. vpn_config parsers & builders
        wg_raw = (
            "[Interface]\n"
            "PrivateKey = AAAA\n"
            "Address = 10.7.0.2/32\n"
            "MTU = 1380\n\n"
            "[Peer]\n"
            "PublicKey = BBBB\n"
            "Endpoint = 203.0.113.10:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "PersistentKeepalive = 25\n"
        )
        wg_node = vc_mod.wireguard(wg_raw)
        self.assertEqual(wg_node["type"], "wireguard")
        self.assertEqual(wg_node["mtu"], 1380)
        self.assertEqual(wg_node["peers"][0]["port"], 51820)

        vless_rel = vc_mod.link(
            "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443"
            "?type=tcp&security=reality&pbk=PUBKEY&sid=ab12&sni=cdn.example.com&fp=chrome#Edge%20Node"
        )
        self.assertEqual(vless_rel["kind"], "vless")
        self.assertEqual(vless_rel["name"], "Edge Node")
        self.assertTrue(vless_rel["node"]["tls"]["reality"]["enabled"])

        vless_ws = vc_mod.link(
            "vless://11111111-1111-1111-1111-111111111111@ws.example.com:8443"
            "?type=ws&path=/ws&host=ws.example.com&security=tls#WS"
        )
        self.assertEqual(vless_ws["node"]["transport"]["type"], "ws")

        hy2 = vc_mod.link("hy2://secretpass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=op#Hy2")
        self.assertEqual(hy2["kind"], "hysteria2")
        self.assertEqual(hy2["node"]["obfs"]["type"], "salamander")

        plain_sub = (
            "vless://11111111-1111-1111-1111-111111111111@a.example.com:443#N1\n"
            "hy2://pw@b.example.com:443#N2\n"
            "invalid://skip\n"
        )
        profs_p, skipped_p = vc_mod.subscription(plain_sub)
        self.assertEqual(len(profs_p), 2)
        self.assertEqual(skipped_p, 1)

        b64_sub = base64.urlsafe_b64encode(plain_sub.encode("utf-8")).decode("ascii")
        profs_b, skipped_b = vc_mod.subscription(b64_sub)
        self.assertEqual(len(profs_b), 2)
        self.assertEqual(skipped_b, 1)

        self.assertEqual(vc_mod.domain_suffixes("https://Example.COM/path, *.рф"), ["example.com", "xn--p1ai"])
        with self.assertRaises(ValueError):
            vc_mod.domain_suffixes("bad host$$$")

        awg_out = vc_mod.awg_adguard("[Interface]\nPrivateKey = k\nDNS = 1.1.1.1\n\n[Peer]\nEndpoint = 1.2.3.4:1\n")
        self.assertIn("DNS = 94.140.14.14, 94.140.15.15", awg_out)
        self.assertNotIn("1.1.1.1", awg_out)

        vc_mod.check_openvpn("client\ndev tun\nproto udp\nremote 198.51.100.1 1194\n<ca>\nCERT\n</ca>\n")
        for bad_ovpn in ("script-security 2\n", "up /tmp/evil.sh\n", "plugin evil.dll\n"):
            with self.assertRaises(ValueError):
                vc_mod.check_openvpn(bad_ovpn)

        for mode_val in ("full", "hybrid", "list"):
            c_out = vc_mod.config(
                vless_rel,
                split=True,
                apps="chrome.exe",
                networks="10.0.0.0/8",
                sites="example.org",
                candidates=[vless_rel, vless_ws] if mode_val == "hybrid" else (),
                automatic_sites=["blocked.example.com"] if mode_val == "list" else None,
                mode=mode_val,
                adguard=True,
            )
            self.assertEqual(c_out["inbounds"][0]["interface_name"], "ZapretManager")
            self.assertEqual(c_out["dns"].get("final"), "adguard")
            if mode_val == "hybrid":
                self.assertTrue(any(o.get("type") == "urltest" for o in c_out["outbounds"]))

        # 2. SSRF & redirect safety for subscription download + corrupt profiles resilience
        self.assertTrue(vp_mod._is_safe_public_https_url("https://sub.example.com/list"))
        for bad_url in (
            "http://sub.example.com/list",
            "https://127.0.0.1/list",
            "https://192.168.1.1/list",
            "https://localhost/list",
            "https://printer.local/list",
        ):
            self.assertFalse(vp_mod._is_safe_public_https_url(bad_url))
        rhandler = vp_mod._SafeSubRedirectHandler()
        sub_req = urllib.request.Request("https://sub.example.com/list")
        with self.assertRaises(urllib.error.URLError):
            rhandler.redirect_request(sub_req, None, 302, "Found", {}, "https://127.0.0.1/secret")

        # 3. download_sing_box_from_github repo pinning, sha256 verification & atomic ZIP install
        fake_sb_bytes = b"MZ" + b"\x00" * (1024 * 1024 + 64)
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("sing-box-1.14.8-windows-amd64/sing-box.exe", fake_sb_bytes)
        good_zip_bytes = zip_buf.getvalue()
        good_sha = hashlib.sha256(good_zip_bytes).hexdigest()

        bad_api = json.dumps(
            {
                "tag_name": "v1.14.9",
                "assets": [
                    {
                        "name": "sing-box-1.14.9-windows-amd64.zip",
                        "browser_download_url": "https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
                        "digest": f"sha256:{'0' * 64}",
                    }
                ],
            }
        ).encode("utf-8")
        with mock.patch.object(bk, "_http_get_bytes", side_effect=[bad_api, good_zip_bytes]):
            ok_bad_sb, msg_bad_sb = vp_mod.download_sing_box_from_github()
        self.assertFalse(ok_bad_sb)
        self.assertIn("SHA-256", msg_bad_sb)

        good_api = json.dumps(
            {
                "tag_name": "v1.14.9",
                "assets": [
                    {
                        "name": "sing-box-1.14.9-windows-amd64.zip",
                        "browser_download_url": "https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
                        "digest": f"sha256:{good_sha}",
                    }
                ],
            }
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            vpn_tmp = Path(tmp) / "vpn"
            with mock.patch.object(vp_mod, "DATA", vpn_tmp), mock.patch.object(
                vp_mod, "get_app_dir", return_value=Path(tmp) / "empty_app"
            ), mock.patch.object(
                bk, "_http_get_bytes", side_effect=[good_api, good_zip_bytes]
            ):
                ok_good_sb, _ = vp_mod.download_sing_box_from_github()
                self.assertTrue(ok_good_sb)
                self.assertEqual((vpn_tmp / "bin" / "sing-box.exe").read_bytes(), fake_sb_bytes)
                self.assertEqual((vpn_tmp / "bin" / "sing-box-version.txt").read_text(encoding="utf-8").strip(), "1.14.9")
                self.assertTrue(vp_mod.sing_box_supports_awg())
                ok_del, _ = vp_mod.delete_downloaded_sing_box()
                self.assertTrue(ok_del)
                self.assertFalse((vpn_tmp / "bin" / "sing-box.exe").exists())
                self.assertFalse(vp_mod.sing_box_supports_awg())

        # 4. network_diagnostics JSONL + AdGuard DoH provider + config theme/language/last_tab
        with tempfile.TemporaryDirectory() as tmp:
            diag_file = Path(tmp) / "net.jsonl"
            with mock.patch.object(nd_mod, "DIAGNOSTICS", diag_file):
                self.assertTrue(nd_mod.record("unit_test_event", ok=True))
            line = json.loads(diag_file.read_text(encoding="utf-8").strip())
            self.assertEqual(line["event"], "unit_test_event")
            self.assertTrue(line["ok"])

            self.assertIn("adguard", bk.DOH_PROVIDERS)

            cfg_p = Path(tmp) / "app_config.json"
            c_obj = cfg_mod.AppConfig(zapret_dir=ZDIR, theme="indigo", language="tt", last_tab=6)
            cfg_mod.save_config(c_obj, cfg_p)
            c_loaded = cfg_mod.load_config(cfg_p)
            self.assertEqual(c_loaded.theme, "indigo")
            self.assertEqual(c_loaded.language, "tt")
            self.assertEqual(c_loaded.last_tab, 6)

    def test_v310_singbox_lx_awg_hybrid_and_no_jitter(self) -> None:
        import json
        from PySide6.QtWidgets import QApplication
        from zapret_gui import ui_main as ui_mod
        from zapret_gui import vpn_config as vc_mod
        from zapret_gui import vpn_page as vp_mod

        # 1. amneziawg parser + sing-box-lx hybrid config generation
        awg_raw = (
            "[Interface]\n"
            "PrivateKey = PRIV\n"
            "Address = 10.8.0.2/32\n"
            "MTU = 1360\n"
            "Jc = 6\n"
            "Jmin = 50\n"
            "Jmax = 1000\n"
            "S1 = 44\n"
            "S2 = 66\n"
            "S3 = 12\n"
            "S4 = 24\n"
            "H1 = 1001\n"
            "H2 = 1002-1099\n"
            "H3 = 2003\n"
            "H4 = 2004\n"
            "I1 = <b 0x1234>\n"
            "HeaderProtectionKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n"
            "ContentPaddingAddition = 50-200\n"
            "RekeyAfterTime = 120\n"
            "RekeyTimeout = 5\n"
            "RejectAfterTime = 180\n"
            "KeepaliveTimeout = 25\n"
            "MaxHandshakeAttempts = 5\n"
            "RandomTrailers = on\n"
            "DisableCookies = off\n\n"
            "[Peer]\n"
            "PublicKey = PUB\n"
            "Endpoint = 203.0.113.20:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
        )
        awg_node = vc_mod.amneziawg(awg_raw)
        self.assertEqual(awg_node["jc"], 6)
        self.assertEqual(awg_node["jmin"], 50)
        self.assertEqual(awg_node["jmax"], 1000)
        self.assertEqual(awg_node["s1"], 44)
        self.assertEqual(awg_node["s4"], 24)
        self.assertEqual(awg_node["h1"], 1001)
        self.assertEqual(awg_node["h2"], "1002-1099")
        self.assertEqual(awg_node["i1"], "<b 0x1234>")
        self.assertEqual(awg_node["header_protection_key"], "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=")
        self.assertEqual(awg_node["content_padding_addition"], "50-200")
        self.assertEqual(awg_node["rekey_after_time"], 120)
        self.assertEqual(awg_node["rekey_timeout"], 5)
        self.assertEqual(awg_node["reject_after_time"], 180)
        self.assertEqual(awg_node["keepalive_timeout"], 25)
        self.assertEqual(awg_node["max_handshake_attempts"], 5)
        self.assertIs(awg_node["random_trailers"], True)
        self.assertIs(awg_node["disable_cookies"], False)

        zero_hpk_node = vc_mod.amneziawg(
            awg_raw.replace(
                "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            )
        )
        self.assertNotIn("header_protection_key", zero_hpk_node)

        awg_cfg = vc_mod.config(
            {"name": "MyAWG", "kind": "awg", "node": awg_node},
            split=True,
            apps="game.exe",
            networks="",
            sites=",".join(vc_mod.DEFAULT_DIRECT_SITES),
            mode="hybrid",
            adguard=True,
        )
        self.assertEqual(awg_cfg["endpoints"][0]["jc"], 6)
        self.assertEqual(awg_cfg["dns"].get("final"), "adguard")
        self.assertTrue(any(r.get("process_name") == ["game.exe"] for r in awg_cfg["route"]["rules"]))
        self.assertTrue(any("ru" in r.get("domain_suffix", []) for r in awg_cfg["route"]["rules"]))

        # 2. Headless UI: single core button disabled+trash when sing-box-lx installed,
        #    AWG gets full hybrid routing, and silent polls never flash busy_bar
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = QApplication.instance() or QApplication([])
        _ = app
        fake_cfg = cfg_mod.AppConfig(
            zapret_dir=ZDIR,
            auto_check_updates=False,
            live_metrics_enabled=False,
            minimize_to_tray=False,
        )
        with tempfile.TemporaryDirectory() as tmp:
            vpn_tmp = Path(tmp) / "vpn"
            bin_tmp = vpn_tmp / "bin"
            bin_tmp.mkdir(parents=True)
            (vpn_tmp / "profiles.json").write_text(
                json.dumps(
                    {
                        "index": 0,
                        "profiles": [{"name": "TestAWG", "kind": "awg", "path": str(vpn_tmp / "awg.conf")}],
                    }
                ),
                encoding="utf-8",
            )
            (vpn_tmp / "awg.conf").write_text(awg_raw, encoding="utf-8")

            # Case A: sing-box-lx NOT installed -> dl enabled, trash hidden, notice visible, default_sites still enabled
            with mock.patch.object(ui_mod, "load_config", return_value=fake_cfg), mock.patch.object(
                ui_mod, "save_config", return_value=None
            ), mock.patch.object(ui_mod.MainWindow, "refresh_all", return_value=None), mock.patch.object(
                vp_mod, "DATA", vpn_tmp
            ), mock.patch.object(
                vp_mod, "STORE", vpn_tmp / "profiles.json"
            ), mock.patch.object(
                vp_mod, "LEGACY_DATA", Path(tmp) / "no_legacy"
            ), mock.patch.object(
                vp_mod, "get_app_dir", return_value=Path(tmp) / "empty_app"
            ):
                win = ui_mod.MainWindow()
                try:
                    self.assertTrue(win.vpn_page.btn_dl_singbox.isEnabled())
                    self.assertTrue(win.vpn_page.btn_del_singbox.isHidden())
                    self.assertFalse(win.vpn_page.lbl_rules_notice.isHidden())
                    self.assertFalse(win.vpn_page.route_mode.isEnabled())
                    self.assertTrue(win.vpn_page.default_sites.isEnabled())

                    # Silent poll never activates busy_bar
                    win.busy_bar.hide()
                    with mock.patch.object(ui_mod.WorkerThread, "start", return_value=None):
                        win._run_async(lambda: 1, lambda _r: None, show_busy=False)
                        self.assertTrue(win.busy_bar.isHidden())
                        win._run_async(lambda: 2, lambda _r: None, show_busy=True)
                        self.assertFalse(win.busy_bar.isHidden())
                    win._workers.clear()
                    win._busy_workers.clear()

                    # Case B: sing-box-lx installed -> dl disabled ("Установлено"), trash visible, AWG rules enabled!
                    (bin_tmp / "sing-box.exe").write_bytes(b"MZ")
                    (bin_tmp / "sing-box-version.txt").write_text("1.14.9\n", encoding="utf-8")
                    (bin_tmp / "sing-box-meta.json").write_text('{"flavor":"sing-box-lx"}', encoding="utf-8")
                    win.vpn_page._refresh_singbox_status()
                    win.vpn_page.sync()
                    self.assertFalse(win.vpn_page.btn_dl_singbox.isEnabled())
                    self.assertFalse(win.vpn_page.btn_del_singbox.isHidden())
                    self.assertTrue(win.vpn_page.btn_del_singbox.isEnabled())
                    self.assertTrue(win.vpn_page.lbl_rules_notice.isHidden())
                    self.assertTrue(win.vpn_page.route_mode.isEnabled())
                    self.assertTrue(win.vpn_page.advanced.isEnabled())

                    win._timer.stop()
                    win._pulse_timer.stop()
                    if getattr(win, "tray", None) is not None:
                        win.tray.hide()
                finally:
                    win._force_quit = True
                    win.close()
                    win.deleteLater()
                    app.processEvents()


if __name__ == "__main__":
    unittest.main()
