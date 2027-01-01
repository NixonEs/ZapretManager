from __future__ import annotations

import hashlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import psutil

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from zapret_gui import backend as bk
from zapret_gui import metrics as mt


class TestWin32ServiceQuery(unittest.TestCase):
    def test_real_win32_bfe_and_missing_service_bypass_sc_exe(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows-only Win32 SCM test")

        with mock.patch.object(bk, "_run_cmd", side_effect=AssertionError("sc.exe should not be called")):
            self.assertEqual(bk._query_service_state_win32("BFE"), "RUNNING")
            self.assertEqual(bk.query_service_state("BFE"), "RUNNING")

            missing = "ZapretManager_NonExistent_Service_99999"
            self.assertEqual(bk._query_service_state_win32(missing), "NOT_FOUND")
            self.assertEqual(bk.query_service_state(missing), "NOT_INSTALLED")

    def test_win32_state_mapping_and_handle_cleanup(self) -> None:
        state_cases = [
            (1, "STOPPED"),
            (2, "START_PENDING"),
            (3, "STOP_PENDING"),
            (4, "RUNNING"),
        ]
        for code, expected in state_cases:
            closed: list[int] = []

            class _FakeAdvapi32:
                def OpenSCManagerW(self, _m, _d, _access):
                    return 101

                def OpenServiceW(self, _scm, _name, _access):
                    return 202

                def QueryServiceStatus(self, _svc, status_ptr):
                    status_ptr._obj.dwCurrentState = code
                    return 1

                def CloseServiceHandle(self, handle):
                    closed.append(handle)
                    return 1

            with mock.patch.object(bk, "_get_advapi32", return_value=_FakeAdvapi32()):
                self.assertEqual(bk._query_service_state_win32("zapret"), expected)
            self.assertEqual(closed, [202, 101])

    def test_win32_error_1060_returns_not_found_and_closes_scm(self) -> None:
        closed: list[int] = []

        class _FakeAdvapi32:
            def OpenSCManagerW(self, _m, _d, _access):
                return 301

            def OpenServiceW(self, _scm, _name, _access):
                return 0

            def CloseServiceHandle(self, handle):
                closed.append(handle)
                return 1

        with mock.patch.object(bk, "_get_advapi32", return_value=_FakeAdvapi32()), mock.patch.object(
            bk.ctypes, "get_last_error", return_value=1060
        ):
            self.assertEqual(bk._query_service_state_win32("missing_svc"), "NOT_FOUND")
        self.assertEqual(closed, [301])

    def test_win32_unexpected_error_returns_none_and_falls_back_to_sc(self) -> None:
        closed: list[int] = []

        class _FakeAdvapi32:
            def OpenSCManagerW(self, _m, _d, _access):
                return 401

            def OpenServiceW(self, _scm, _name, _access):
                return 0

            def CloseServiceHandle(self, handle):
                closed.append(handle)
                return 1

        with mock.patch.object(bk, "_get_advapi32", return_value=_FakeAdvapi32()), mock.patch.object(
            bk.ctypes, "get_last_error", return_value=5
        ):
            self.assertIsNone(bk._query_service_state_win32("zapret"))
        self.assertEqual(closed, [401])

        sc_out = "SERVICE_NAME: zapret\n        STATE              : 4  RUNNING"
        with mock.patch.object(bk, "_query_service_state_win32", return_value=None), mock.patch.object(
            bk, "_run_cmd", return_value=(0, sc_out, "")
        ) as run_mock:
            self.assertEqual(bk.query_service_state("zapret"), "RUNNING")
            run_mock.assert_called_once()


class TestIpsetInfoCache(unittest.TestCase):
    def test_cache_avoids_reread_and_invalidates_on_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zdir = Path(tmp)
            lists_dir = zdir / "lists"
            lists_dir.mkdir()
            ipset_file = lists_dir / "ipset-all.txt"
            backup_file = lists_dir / "ipset-all.txt.backup"
            ipset_file.write_text("1.1.1.0/24\n8.8.8.0/24\n", encoding="utf-8")

            orig_read_text = Path.read_text
            read_calls = 0

            def _counting_read_text(path_self: Path, *args, **kwargs):
                nonlocal read_calls
                if path_self == ipset_file:
                    read_calls += 1
                return orig_read_text(path_self, *args, **kwargs)

            with mock.patch.object(Path, "read_text", autospec=True, side_effect=_counting_read_text):
                res1 = bk.get_ipset_info(str(zdir))
                res2 = bk.get_ipset_info(str(zdir))
                self.assertEqual(res1, ("loaded", 2, False))
                self.assertEqual(res2, ("loaded", 2, False))
                self.assertEqual(read_calls, 1)

                # Creating backup file updates has_backup without re-reading ipset-all.txt
                backup_file.write_text("1.1.1.0/24\n", encoding="utf-8")
                res3 = bk.get_ipset_info(str(zdir))
                self.assertEqual(res3, ("loaded", 2, True))
                self.assertEqual(read_calls, 1)

                # Changing file content/size triggers a re-read
                ipset_file.write_text("203.0.113.113/32\n", encoding="utf-8")
                st = ipset_file.stat()
                os.utime(ipset_file, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
                res4 = bk.get_ipset_info(str(zdir))
                self.assertEqual(res4, ("none", 1, True))
                self.assertEqual(read_calls, 2)

                # Changing to empty triggers another re-read -> "any"
                ipset_file.write_text("", encoding="utf-8")
                res5 = bk.get_ipset_info(str(zdir))
                self.assertEqual(res5, ("any", 0, True))
                self.assertEqual(read_calls, 3)


class TestSinglePassProcessMetrics(unittest.TestCase):
    def test_classify_process_group(self) -> None:
        self.assertEqual(mt.classify_process_group("winws2.exe"), "zapret")
        self.assertEqual(mt.classify_process_group("WINWS.EXE"), "zapret")
        self.assertEqual(mt.classify_process_group("TgWsProxy_windows.exe"), "tg")
        self.assertEqual(mt.classify_process_group("tg-ws-proxy-rs.exe"), "tg")
        self.assertEqual(mt.classify_process_group("tg_ws_proxy_rs_x64.exe"), "tg")
        self.assertEqual(mt.classify_process_group("sing-box.exe"), "vpn")
        self.assertIsNone(mt.classify_process_group("chrome.exe"))
        self.assertIsNone(mt.classify_process_group(""))

    def test_single_pass_collects_zapret_tg_vpn_and_handles_errors(self) -> None:
        class _FakeProc:
            def __init__(
                self,
                pid: int,
                name: str,
                ctime: float,
                rss_mb: float,
                cpu: float,
                fail_mem: bool = False,
            ) -> None:
                self.pid = pid
                self.info = {"pid": pid, "name": name, "create_time": ctime}
                self._ctime = ctime
                self._rss = int(rss_mb * 1024 * 1024)
                self._cpu = cpu
                self._fail_mem = fail_mem
                self._primed = False

            def memory_info(self):
                if self._fail_mem:
                    raise psutil.NoSuchProcess(self.pid)
                return SimpleNamespace(rss=self._rss)

            def cpu_percent(self, interval=None):
                if not self._primed:
                    self._primed = True
                    return 0.0
                return self._cpu

            def create_time(self):
                return self._ctime

        class _BrokenInfoProc:
            @property
            def info(self):
                raise psutil.AccessDenied(9999)

        now = 1_700_000_100.0
        procs = [
            _FakeProc(101, "winws2.exe", now - 60.0, 12.0, 1.5),
            _FakeProc(202, "tg-ws-proxy-rs.exe", now - 30.0, 8.0, 0.7),
            _FakeProc(303, "sing-box.exe", now - 120.0, 24.5, 2.3),
            _FakeProc(404, "TgWsProxy_windows.exe", now - 10.0, 5.0, 0.0, fail_mem=True),
            _FakeProc(505, "notepad.exe", now - 5.0, 4.0, 0.1),
            _BrokenInfoProc(),
        ]

        collector = mt.ProcessMetricsCollector()
        with mock.patch.object(mt.psutil, "process_iter", return_value=iter(procs)) as iter_mock, mock.patch.object(
            mt.time, "time", return_value=now
        ):
            res = collector.collect()

        iter_mock.assert_called_once_with(["pid", "name", "create_time"])
        self.assertEqual(set(res.keys()), {"zapret", "tg", "vpn"})

        self.assertTrue(res["zapret"].running)
        self.assertEqual(res["zapret"].pids, [101])
        self.assertAlmostEqual(res["zapret"].ram_mb, 12.0, places=1)
        self.assertAlmostEqual(res["zapret"].cpu_pct, 1.5, places=1)
        self.assertAlmostEqual(res["zapret"].uptime_sec, 60.0, places=1)

        self.assertTrue(res["tg"].running)
        self.assertEqual(res["tg"].pids, [202])
        self.assertAlmostEqual(res["tg"].ram_mb, 8.0, places=1)
        self.assertAlmostEqual(res["tg"].cpu_pct, 0.7, places=1)

        self.assertTrue(res["vpn"].running)
        self.assertEqual(res["vpn"].pids, [303])
        self.assertAlmostEqual(res["vpn"].ram_mb, 24.5, places=1)
        self.assertAlmostEqual(res["vpn"].cpu_pct, 2.3, places=1)
        self.assertAlmostEqual(res["vpn"].uptime_sec, 120.0, places=1)

        # Second pass with empty process list evicts stale cache entries cleanly
        with mock.patch.object(mt.psutil, "process_iter", return_value=iter([])) as iter_mock2:
            res2 = collector.collect()
        iter_mock2.assert_called_once_with(["pid", "name", "create_time"])
        self.assertFalse(res2["zapret"].running)
        self.assertFalse(res2["tg"].running)
        self.assertFalse(res2["vpn"].running)
        self.assertEqual(collector._cache, {})


class TestSha256SelfUpdate(unittest.TestCase):
    def test_parse_sha256sums_dict_and_target_compat(self) -> None:
        h1 = "a" * 64
        h2 = "B" * 64
        h3 = "c" * 64
        text = (
            "# SHA256 checksums\n"
            f"{h1}  ZapretManager-v3.6.0-portable.zip\n"
            f"{h2} *dist/ZapretManager.exe\n"
            f"SHA256 (release/extra.bin) = {h3}\n"
            "malformed line\n"
        )
        mapping = bk.parse_sha256sums(text)
        self.assertIsInstance(mapping, dict)
        self.assertEqual(
            mapping,
            {
                "ZapretManager-v3.6.0-portable.zip": h1,
                "ZapretManager.exe": h2.lower(),
                "extra.bin": h3,
            },
        )
        # Backward-compatible 2-argument form
        self.assertEqual(bk.parse_sha256sums(text, "zapretmanager-v3.6.0-portable.zip"), h1)
        self.assertEqual(bk.parse_sha256sums(text, "ZapretManager.exe"), h2.lower())
        self.assertIsNone(bk.parse_sha256sums(text, "missing.zip"))

    def test_verify_file_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "asset.zip"
            payload = b"PK\x03\x04zapret-manager-update-test" * 50
            p.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()

            self.assertTrue(bk.verify_file_sha256(p, digest))
            self.assertTrue(bk.verify_file_sha256(p, digest.upper()))
            self.assertFalse(bk.verify_file_sha256(p, "0" * 64))
            self.assertFalse(bk.verify_file_sha256(p, "not-a-valid-hex"))
            self.assertFalse(bk.verify_file_sha256(Path(tmp) / "missing.zip", digest))

    def test_download_and_launch_app_update_rejects_on_disk_sha256_mismatch(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("ZapretManager/ZapretManager.exe", b"MZ" + b"\x00" * 1200)
            zf.writestr("ZapretManager/_internal/base.pyd", b"pyd")
        zip_bytes = buf.getvalue()
        good_digest = hashlib.sha256(zip_bytes).hexdigest()
        sums_bytes = f"{good_digest}  ZapretManager-v3.6.0-portable.zip\n".encode("utf-8")

        rel = bk.AppReleaseInfo(
            local_version="3.5.2",
            remote_version="3.6.0",
            update_available=True,
            release_url="https://github.com/NixonEs/ZapretManager/releases/tag/v3.6.0",
            zip_url="https://github.com/NixonEs/ZapretManager/releases/download/v3.6.0/ZapretManager-v3.6.0-portable.zip",
            sha256_url="https://github.com/NixonEs/ZapretManager/releases/download/v3.6.0/SHA256SUMS.txt",
            zip_name="ZapretManager-v3.6.0-portable.zip",
        )

        with mock.patch.object(bk.sys, "frozen", True, create=True), mock.patch.object(
            bk, "_http_get_bytes", side_effect=[sums_bytes, zip_bytes]
        ), mock.patch.object(bk, "verify_file_sha256", return_value=False) as verify_file_mock, mock.patch.object(
            bk.subprocess, "Popen"
        ) as popen_mock:
            ok, restart, msg = bk.download_and_launch_app_update(rel)

        self.assertFalse(ok)
        self.assertFalse(restart)
        self.assertIn("SHA-256", msg)
        verify_file_mock.assert_called_once()
        popen_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
