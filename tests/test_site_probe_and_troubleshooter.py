from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from PySide6.QtWidgets import QApplication

from zapret_gui import backend
from zapret_gui import site_probe as sp
from zapret_gui import site_troubleshooter as st
from zapret_gui import windivert_guard as wg


def _proc(rc: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["curl.exe"], returncode=rc, stdout=stdout, stderr=stderr)


class TestSiteProbe(unittest.TestCase):
    def test_stage_ok_and_timings_conversion(self) -> None:
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(0, "200|0.012|0.045|0.120|0.250|40960"),
        ) as m_run:
            res = sp.probe_url_staged("https://example.com", name="Example")

        self.assertTrue(res.ok)
        self.assertEqual(res.failed_stage, "")
        self.assertEqual(res.name, "Example")
        self.assertEqual(res.domain, "example.com")
        self.assertEqual(res.http_code, "200")
        self.assertEqual(res.bytes_read, 40960)
        self.assertAlmostEqual(res.dns_ms, 12.0)
        self.assertAlmostEqual(res.tcp_ms, 45.0)
        self.assertAlmostEqual(res.tls_ms, 120.0)
        self.assertAlmostEqual(res.total_ms, 250.0)
        self.assertIsNone(res.quic_ok)

        args, kwargs = m_run.call_args
        cmd = args[0]
        self.assertIn("--noproxy", cmd)
        self.assertIn("--", cmd)
        sep_idx = cmd.index("--")
        self.assertEqual(cmd[sep_idx + 1], "https://example.com")
        self.assertEqual(kwargs.get("creationflags"), sp.CREATE_NO_WINDOW)

    def test_stage_dns_failure_rc6_and_zero_dns_time(self) -> None:
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(6, "000|0.000|0.000|0.000|0.100|0", "Could not resolve host"),
        ):
            res = sp.probe_url_staged("https://blocked.example")
        self.assertFalse(res.ok)
        self.assertEqual(res.failed_stage, "DNS")

        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(28, "000|0.000|0.000|0.000|5.000|0"),
        ):
            res2 = sp.probe_url_staged("https://blocked.example")
        self.assertFalse(res2.ok)
        self.assertEqual(res2.failed_stage, "DNS")

    def test_stage_tcp_failure(self) -> None:
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(7, "000|0.010|0.000|0.000|0.500|0", "Failed to connect"),
        ):
            res = sp.probe_url_staged("https://tcp-blocked.example")
        self.assertFalse(res.ok)
        self.assertEqual(res.failed_stage, "TCP")

    def test_stage_tls_failure(self) -> None:
        for rc in (35, 56, 60):
            with mock.patch(
                "zapret_gui.site_probe.subprocess.run",
                return_value=_proc(rc, "000|0.010|0.040|0.000|0.500|0", "TLS error"),
            ):
                res = sp.probe_url_staged("https://tls-blocked.example")
            self.assertFalse(res.ok)
            self.assertEqual(res.failed_stage, "TLS")

        # rc=28 with zero tls_ms on https -> TLS
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(28, "000|0.010|0.040|0.000|5.000|0"),
        ):
            res2 = sp.probe_url_staged("https://tls-timeout.example")
        self.assertFalse(res2.ok)
        self.assertEqual(res2.failed_stage, "TLS")

    def test_stage_data_36kb_freeze(self) -> None:
        # Timeout (rc=28) after TLS with 16 KB downloaded
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(28, "200|0.010|0.030|0.090|6.000|16384"),
        ):
            res = sp.probe_url_staged("https://cdn.discordapp.com/assets/", min_bytes=36864)
        self.assertFalse(res.ok)
        self.assertEqual(res.failed_stage, "DATA_36KB")
        self.assertIn("зависание", res.detail.lower())
        self.assertIn("тспу", res.detail.lower())

        # require_min_bytes=True with short successful response
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(0, "200|0.010|0.030|0.090|0.500|20000"),
        ):
            res2 = sp.probe_url_staged(
                "https://speed.cloudflare.com/__down?bytes=40960",
                min_bytes=36864,
                require_min_bytes=True,
            )
        self.assertFalse(res2.ok)
        self.assertEqual(res2.failed_stage, "DATA_36KB")

    def test_stage_http_failure(self) -> None:
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(0, "000|0.010|0.030|0.080|0.200|0"),
        ):
            res = sp.probe_url_staged("https://empty.example")
        self.assertFalse(res.ok)
        self.assertEqual(res.failed_stage, "HTTP")

        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            return_value=_proc(22, "403|0.010|0.030|0.080|0.200|0"),
        ):
            res2 = sp.probe_url_staged("https://http-err.example")
        self.assertFalse(res2.ok)
        self.assertEqual(res2.failed_stage, "HTTP")

    def test_stage_quic_failure_and_unsupported(self) -> None:
        # HTTP/3 blocked while HTTPS TCP succeeds -> failed_stage="QUIC", quic_ok=False
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            side_effect=[
                _proc(0, "200|0.010|0.030|0.080|0.200|4096"),
                _proc(7, "000", "Failed to connect UDP 443"),
            ],
        ):
            res = sp.probe_url_staged("https://quic-blocked.example", check_quic=True)
        self.assertTrue(res.ok)
        self.assertEqual(res.failed_stage, "QUIC")
        self.assertIs(res.quic_ok, False)

        # curl does not support --http3-only (rc=2) -> quic_ok=None
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            side_effect=[
                _proc(0, "200|0.010|0.030|0.080|0.200|4096"),
                _proc(2, "", "curl: option --http3-only: is unknown"),
            ],
        ):
            res2 = sp.probe_url_staged("https://no-h3.example", check_quic=True)
        self.assertTrue(res2.ok)
        self.assertEqual(res2.failed_stage, "")
        self.assertIsNone(res2.quic_ok)

        # HTTP/3 succeeds -> quic_ok=True
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            side_effect=[
                _proc(0, "200|0.010|0.030|0.080|0.200|4096"),
                _proc(0, "200"),
            ],
        ):
            res3 = sp.probe_url_staged("https://h3-ok.example", check_quic=True)
        self.assertTrue(res3.ok)
        self.assertEqual(res3.failed_stage, "")
        self.assertIs(res3.quic_ok, True)

    def test_flag_injection_rejected(self) -> None:
        bad_urls = [
            "",
            "   ",
            "-K evil.conf",
            "--config=evil.conf",
            "https://example.com\n--output=pwn",
            "https://example.com\x00evil",
            "https://example.com --next http://evil",
            "file:///C:/Windows/win.ini",
            "ftp://example.com/file",
            "https://-evil.com/",
            "https://user:pass@example.com/",
            "https:///no-host",
        ]
        with mock.patch("zapret_gui.site_probe.subprocess.run") as m_run:
            for bad in bad_urls:
                with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                    sp.probe_url_staged(bad)
            m_run.assert_not_called()

    def test_probe_discord_cdn_freeze(self) -> None:
        with mock.patch(
            "zapret_gui.site_probe.subprocess.run",
            side_effect=[
                _proc(28, "200|0.01|0.03|0.08|6.0|16000"),
                _proc(0, "200|0.01|0.03|0.08|0.5|40960"),
            ],
        ) as m_run:
            results = sp.probe_discord_cdn_freeze(timeout=6.0)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].failed_stage, "DATA_36KB")
        self.assertTrue(results[1].ok)
        self.assertIn("cdn.discordapp.com", m_run.call_args_list[0].args[0][-1])
        self.assertIn("speed.cloudflare.com/__down?bytes=40960", m_run.call_args_list[1].args[0][-1])


class TestSiteTroubleshooter(unittest.TestCase):
    def test_normalize_domain_valid_and_invalid(self) -> None:
        self.assertEqual(st.normalize_domain("  HTTPS://*.Discord.COM:443/channels/@me?a=1#b. "), "discord.com")
        self.assertEqual(st.normalize_domain("youtube.com."), "youtube.com")
        self.assertEqual(st.normalize_domain("пример.рф"), "пример.рф".encode("idna").decode("ascii"))
        self.assertEqual(st.normalize_domain("http://cdn.discordapp.com/assets/"), "cdn.discordapp.com")

        for bad in (
            "",
            "   ",
            "localhost",
            "ftp://example.com",
            "example.com\nfoo",
            "-bad.com",
            "bad-.com",
            "a..b.com",
            "http://user@example.com",
            "example.com:99999",
            "123.456",
            "bad*mid.example.com",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                st.normalize_domain(bad)

    def _make_zdir(
        self,
        tmp: str,
        exclude: str = "",
        exclude_user: str = "",
        general_user: str = "",
    ) -> str:
        zdir = Path(tmp) / "zapret"
        lists = zdir / "lists"
        lists.mkdir(parents=True, exist_ok=True)
        (lists / "list-exclude.txt").write_text(exclude, encoding="utf-8")
        (lists / "list-exclude-user.txt").write_text(exclude_user, encoding="utf-8")
        (lists / "list-general-user.txt").write_text(general_user, encoding="utf-8")
        return str(zdir)

    def test_conflict_detection_across_lists_hosts_and_vpn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zdir = self._make_zdir(
                tmp,
                exclude="discord.com\n",
                exclude_user="cdn.discordapp.com\n",
                general_user="discordapp.com\n",
            )
            fake_sysroot = Path(tmp) / "Windows"
            hosts_file = fake_sysroot / "System32" / "drivers" / "etc" / "hosts"
            hosts_file.parent.mkdir(parents=True, exist_ok=True)
            hosts_file.write_text("0.0.0.0 cdn.discordapp.com # local block\n", encoding="utf-8")

            fake_probe = sp.StagedProbeResult(
                name="cdn.discordapp.com",
                url="https://cdn.discordapp.com",
                domain="cdn.discordapp.com",
                ok=False,
                failed_stage="TLS",
                http_code="000",
                bytes_read=0,
                dns_ms=10.0,
                tcp_ms=30.0,
                tls_ms=0.0,
                total_ms=200.0,
                quic_ok=False,
                detail="TLS failed",
            )

            with (
                mock.patch.dict(os.environ, {"SystemRoot": str(fake_sysroot)}),
                mock.patch("zapret_gui.site_troubleshooter.probe_url_staged", return_value=fake_probe),
                mock.patch("zapret_gui.site_troubleshooter.urllib.request.urlopen") as m_doh,
            ):
                diag = st.diagnose_site(
                    "cdn.discordapp.com",
                    zdir,
                    vpn_running=True,
                    vpn_direct_domains=("discordapp.com",),
                    vpn_force_domains=("cdn.discordapp.com",),
                )

            m_doh.assert_not_called()
            joined = "\n".join(diag.conflicts)
            self.assertIn("list-exclude-user.txt", joined)
            self.assertIn("list-general-user.txt", joined)
            self.assertIn("hosts", joined)
            self.assertIn("0.0.0.0", joined)
            self.assertIn("прямого обхода VPN", joined)
            self.assertIn("принудительном списке VPN", joined)
            action_keys = [k for k, _ in diag.recommended_actions]
            self.assertIn("remove_from_exclude", action_keys)
            self.assertIn("run_auto_strategy", action_keys)
            self.assertIn("route_via_vpn", action_keys)

    def test_doh_fallback_on_dns_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zdir = self._make_zdir(tmp)
            fake_sysroot = Path(tmp) / "NoWindows"
            dns_probe = sp.StagedProbeResult(
                name="blocked.example",
                url="https://blocked.example",
                domain="blocked.example",
                ok=False,
                failed_stage="DNS",
                http_code="000",
                bytes_read=0,
                dns_ms=0.0,
                tcp_ms=0.0,
                tls_ms=0.0,
                total_ms=50.0,
                quic_ok=None,
                detail="DNS failed",
            )
            doh_json = json.dumps(
                {"Status": 0, "Answer": [{"name": "blocked.example.", "type": 1, "data": "93.184.216.34"}]}
            ).encode("utf-8")

            class _FakeResp(io.BytesIO):
                def __enter__(self) -> "_FakeResp":
                    return self

                def __exit__(self, *args: object) -> None:
                    self.close()

            with (
                mock.patch.dict(os.environ, {"SystemRoot": str(fake_sysroot)}),
                mock.patch("zapret_gui.site_troubleshooter.probe_url_staged", return_value=dns_probe),
                mock.patch("zapret_gui.site_troubleshooter.urllib.request.urlopen", return_value=_FakeResp(doh_json)) as m_open,
            ):
                diag = st.diagnose_site("blocked.example", zdir)

            self.assertIs(diag.doh_ok, True)
            self.assertEqual(diag.doh_ips, ["93.184.216.34"])
            self.assertIn("93.184.216.34", diag.summary)
            req = m_open.call_args.args[0]
            self.assertIn("1.1.1.1/dns-query", req.full_url)
            self.assertEqual(req.get_header("Accept"), "application/dns-json")
            self.assertEqual(m_open.call_args.kwargs.get("timeout"), 4.0)
            self.assertEqual(diag.recommended_actions[0][0], "enable_doh")

            # DoH returns NXDOMAIN -> doh_ok=False
            nx_json = json.dumps({"Status": 3, "Answer": []}).encode("utf-8")
            with (
                mock.patch.dict(os.environ, {"SystemRoot": str(fake_sysroot)}),
                mock.patch("zapret_gui.site_troubleshooter.probe_url_staged", return_value=dns_probe),
                mock.patch("zapret_gui.site_troubleshooter.urllib.request.urlopen", return_value=_FakeResp(nx_json)),
            ):
                diag_nx = st.diagnose_site("nonexistent.example", zdir)
            self.assertIs(diag_nx.doh_ok, False)
            self.assertEqual(diag_nx.doh_ips, [])

            # DoH network error -> doh_ok=None
            with (
                mock.patch.dict(os.environ, {"SystemRoot": str(fake_sysroot)}),
                mock.patch("zapret_gui.site_troubleshooter.probe_url_staged", return_value=dns_probe),
                mock.patch(
                    "zapret_gui.site_troubleshooter.urllib.request.urlopen",
                    side_effect=urllib.error.URLError("offline"),
                ),
            ):
                diag_err = st.diagnose_site("offline.example", zdir)
            self.assertIsNone(diag_err.doh_ok)
            self.assertEqual(diag_err.doh_ips, [])

    def test_dialog_offscreen_instantiation_and_actions(self) -> None:
        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        called: list[tuple[str, str]] = []
        dlg = st.SiteTroubleshooterDialog(
            zdir="",
            initial_domain="discord.com",
            on_add_general=lambda d: called.append(("add_general", d)),
            on_remove_exclude=lambda d: called.append(("remove_exclude", d)),
            on_route_vpn=lambda d: called.append(("route_vpn", d)),
            on_enable_doh=lambda d: called.append(("enable_doh", d)),
            on_auto_strategy=lambda d: called.append(("auto_strategy", d)),
        )
        try:
            self.assertEqual(
                set(dlg.stage_pills.keys()),
                {"DNS", "TCP", "TLS", "DATA_36KB", "HTTP", "QUIC"},
            )
            self.assertEqual(dlg.stage_pills["DATA_36KB"].text(), "Данные 36 КБ")

            diag = st.SiteDiagnosis(
                domain="discord.com",
                probe=sp.StagedProbeResult(
                    name="discord.com",
                    url="https://discord.com",
                    domain="discord.com",
                    ok=False,
                    failed_stage="DATA_36KB",
                    http_code="200",
                    bytes_read=16384,
                    dns_ms=10.0,
                    tcp_ms=25.0,
                    tls_ms=70.0,
                    total_ms=6000.0,
                    quic_ok=None,
                    detail="Зависание ТСПУ",
                ),
                conflicts=["Найден в list-exclude-user.txt"],
                doh_ok=None,
                doh_ips=[],
                summary="Зависание после TLS.",
                recommended_actions=[
                    ("remove_from_exclude", "Убрать из исключений"),
                    ("add_to_general", "Добавить в обход DPI"),
                    ("route_via_vpn", "Пустить через VPN"),
                    ("run_auto_strategy", "Подобрать стратегию"),
                ],
            )
            dlg.apply_diagnosis(diag)
            self.assertEqual(dlg.summary_label.text(), "Зависание после TLS.")
            self.assertEqual(dlg.conflicts_list.count(), 1)
            self.assertIn("✕", dlg.stage_pills["DATA_36KB"].text())
            self.assertIn("н/д", dlg.stage_pills["QUIC"].text())

            dlg.action_buttons["remove_from_exclude"].click()
            dlg.action_buttons["add_to_general"].click()
            dlg.action_buttons["route_via_vpn"].click()
            dlg.action_buttons["run_auto_strategy"].click()
            self.assertEqual(
                called,
                [
                    ("remove_exclude", "discord.com"),
                    ("add_general", "discord.com"),
                    ("route_vpn", "discord.com"),
                    ("auto_strategy", "discord.com"),
                ],
            )
        finally:
            dlg.close()
            dlg.deleteLater()


class TestWinDivertGuard(unittest.TestCase):
    def test_healthy_running_and_stopped(self) -> None:
        with mock.patch.object(
            backend,
            "query_service_state",
            side_effect=lambda name: "RUNNING" if name == "WinDivert" else "NOT_INSTALLED",
        ):
            health = wg.check_windivert_health()
            self.assertFalse(health.stuck_stop_pending)
            self.assertEqual(health.state, "RUNNING")
            self.assertEqual(health.drivers, {"WinDivert": "RUNNING", "WinDivert14": "NOT_INSTALLED"})
            self.assertTrue(wg.is_soft_stop_safe())

    def test_stop_pending_detected_for_windivert_and_windivert14(self) -> None:
        with mock.patch.object(
            backend,
            "query_service_state",
            side_effect=lambda name: "STOP_PENDING" if name == "WinDivert" else "NOT_INSTALLED",
        ):
            health = wg.check_windivert_health()
            self.assertTrue(health.stuck_stop_pending)
            self.assertEqual(health.state, "STOP_PENDING")
            self.assertIn("WinDivert", health.detail)
            self.assertIn("перезагруз", health.advice.lower())
            self.assertFalse(wg.is_soft_stop_safe())

        with mock.patch.object(
            backend,
            "query_service_state",
            side_effect=lambda name: "STOPPED" if name == "WinDivert" else "STOP_PENDING",
        ):
            health14 = wg.check_windivert_health()
            self.assertTrue(health14.stuck_stop_pending)
            self.assertEqual(health14.state, "STOP_PENDING")
            self.assertIn("WinDivert14", health14.detail)

    def test_describe_soft_stop_policy(self) -> None:
        text = wg.describe_soft_stop_policy()
        self.assertIn("WinDivert", text)
        self.assertIn("ядр", text.lower())
        self.assertIn("удален", text.lower())


if __name__ == "__main__":
    unittest.main()
