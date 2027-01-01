"""Unit tests for smart VPN subscriptions (vpn_subs) and mixed proxy UI in VpnPage."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QPushButton

from zapret_gui import vpn_page
from zapret_gui import vpn_subs


class _DummyOwner:
    def __init__(self) -> None:
        self.logs: list[str] = []
        self.toasts: list[tuple[str, str]] = []
        self.vpn_start_progress = QPushButton()
        self.vpn_start_progress.hide()

    def log(self, msg: str) -> None:
        self.logs.append(str(msg))

    def show_toast(self, msg: str, kind: str = "info", duration: int = 3000) -> None:
        self.toasts.append((str(msg), str(kind)))

    def _run_async(self, fn, done, *args, busy_btn=None, busy_text="", on_finally=None):
        try:
            res = fn(*args)
            if done is not None:
                done(res)
        finally:
            if on_finally is not None:
                on_finally()

    def _ensure_admin_ui(self) -> bool:
        return True

    def _switch_page(self, _idx: int) -> None:
        pass

    def _notify_watchdog_intentional(self, _svc: str, _running: bool) -> None:
        pass

    def _sync_tray_menu(self) -> None:
        pass


class TestVpnSubsHelpers(unittest.TestCase):
    def test_parse_subscription_userinfo_valid_and_malformed(self) -> None:
        header = "Upload=1024; DOWNLOAD=2048; total=10240; expire=1800000000; badtoken; foo=bar; upload_extra=9"
        parsed = vpn_subs.parse_subscription_userinfo(header)
        self.assertEqual(
            parsed,
            {"upload": 1024, "download": 2048, "total": 10240, "expire": 1800000000},
        )
        # Negative values ignored, malformed float strings handled cleanly
        self.assertEqual(
            vpn_subs.parse_subscription_userinfo("upload=-5; download=notanint; total=4096.0"),
            {"total": 4096},
        )
        self.assertEqual(vpn_subs.parse_subscription_userinfo(""), {})

    def test_decode_profile_title(self) -> None:
        encoded = base64.b64encode("Моя Подписка".encode("utf-8")).decode("ascii").rstrip("=")
        self.assertEqual(vpn_subs.decode_profile_title(f"base64:{encoded}"), "Моя Подписка")
        self.assertEqual(vpn_subs.decode_profile_title("Plain Title"), "Plain Title")
        self.assertEqual(vpn_subs.decode_profile_title(""), "")

    def test_format_subscription_summary_variants(self) -> None:
        gb = 1024 ** 3
        info_full = vpn_subs.SubscriptionInfo(
            url="https://sub.example.com/a",
            upload_bytes=int(2.4 * gb),
            download_bytes=int(10.0 * gb),
            total_bytes=int(100.0 * gb),
            expire_ts=1811808000,  # 2027-06-01 00:00:00 UTC
        )
        summary = vpn_subs.format_subscription_summary(info_full)
        self.assertIn("Трафик: 12.4 GB / 100.0 GB (осталось 87.6 GB)", summary)
        self.assertIn("до 2027-06-01", summary)

        # Missing total & expire
        info_no_total = vpn_subs.SubscriptionInfo(
            url="https://sub.example.com/b",
            upload_bytes=0,
            download_bytes=int(5.0 * gb),
            total_bytes=0,
            expire_ts=None,
        )
        summary_no_total = vpn_subs.format_subscription_summary(info_no_total)
        self.assertIn("Трафик: 5.0 GB", summary_no_total)
        self.assertNotIn("осталось", summary_no_total)
        self.assertNotIn("до ", summary_no_total)

        # Empty info
        info_empty = vpn_subs.SubscriptionInfo(url="https://sub.example.com/c")
        self.assertEqual(vpn_subs.format_subscription_summary(info_empty), "Подписка без данных о квоте")

    def test_pick_fastest_profile_index(self) -> None:
        profiles = [
            {"id": "p1", "name": "Node 1"},
            {"id": "p2", "name": "Node 2"},
            {"name": "Node 3"},
            {"id": "p4", "name": "Node 4"},
        ]
        latency_map = {
            "p1": 120,
            "p2": None,
            "Node 3": 38,
            "p4": 65,
        }
        self.assertEqual(vpn_subs.pick_fastest_profile_index(profiles, latency_map), 2)
        self.assertIsNone(vpn_subs.pick_fastest_profile_index(profiles, {"p1": None, "p2": None}))
        self.assertIsNone(vpn_subs.pick_fastest_profile_index([], latency_map))
        self.assertIsNone(vpn_subs.pick_fastest_profile_index(profiles, {}))

    def test_is_subscription_stale(self) -> None:
        now = 1_000_000.0
        ttl = 6 * 3600
        self.assertTrue(vpn_subs.is_subscription_stale(0.0, now=now, ttl_sec=ttl))
        self.assertTrue(vpn_subs.is_subscription_stale(-10.0, now=now, ttl_sec=ttl))
        self.assertTrue(vpn_subs.is_subscription_stale(now - ttl, now=now, ttl_sec=ttl))
        self.assertTrue(vpn_subs.is_subscription_stale(now - ttl - 1, now=now, ttl_sec=ttl))
        self.assertFalse(vpn_subs.is_subscription_stale(now - ttl + 1, now=now, ttl_sec=ttl))
        self.assertFalse(vpn_subs.is_subscription_stale(now - 60, now=now, ttl_sec=ttl))


class TestVpnPageSmartSubsAndMixed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def _make_page(self, tmp_dir: Path, initial_doc: dict | None = None):
        tmp_data = tmp_dir / "vpn"
        tmp_store = tmp_data / "profiles.json"
        tmp_data.mkdir(parents=True, exist_ok=True)
        if initial_doc is not None:
            tmp_store.write_text(json.dumps(initial_doc, ensure_ascii=False), encoding="utf-8")
        owner = _DummyOwner()
        home_btn = QPushButton()
        patches = [
            mock.patch.object(vpn_page, "DATA", tmp_data),
            mock.patch.object(vpn_page, "STORE", tmp_store),
            mock.patch.object(vpn_page, "LEGACY_DATA", tmp_dir / "legacy_nonexistent"),
            mock.patch.object(vpn_page.dpapi, "restrict_path_acl", return_value=(True, "ok")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        page = vpn_page.VpnPage(owner, home_btn)
        return page, owner, tmp_data, tmp_store

    def test_download_with_meta_and_backward_compat_download(self) -> None:
        b64_title = base64.b64encode("VIP Подписка".encode("utf-8")).decode("ascii")
        fake_headers = {
            "Subscription-Userinfo": "upload=100; download=900; total=10000; expire=1811808000",
            "Profile-Title": f"base64:{b64_title}",
        }

        class _FakeResp:
            def __init__(self) -> None:
                self.headers = fake_headers

            def read(self, _n: int = -1) -> bytes:
                return b"vless://11111111-1111-1111-1111-111111111111@example.com:443#DE"

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class _FakeOpener:
            def open(self, _req, timeout=20):
                return _FakeResp()

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            profiles, skipped, meta = vpn_page.download_with_meta("https://sub.example.com/list")
            self.assertEqual(len(profiles), 1)
            self.assertEqual(skipped, 0)
            self.assertEqual(meta["upload_bytes"], 100)
            self.assertEqual(meta["download_bytes"], 900)
            self.assertEqual(meta["total_bytes"], 10000)
            self.assertEqual(meta["expire_ts"], 1811808000)
            self.assertEqual(meta["title"], "VIP Подписка")

            p2, s2 = vpn_page.download("https://sub.example.com/list")
            self.assertEqual(len(p2), 1)
            self.assertEqual(s2, 0)

    def test_fastest_node_button_uses_latency_and_probes_if_empty(self) -> None:
        initial = {
            "index": 0,
            "profiles": [
                {
                    "id": "n1",
                    "name": "Slow Node",
                    "kind": "vless",
                    "source": "https://sub.example.com/s",
                    "node": {"type": "vless", "server": "198.51.100.1", "server_port": 443, "uuid": "u1"},
                },
                {
                    "id": "n2",
                    "name": "Fast Node",
                    "kind": "vless",
                    "source": "https://sub.example.com/s",
                    "node": {"type": "vless", "server": "198.51.100.2", "server_port": 443, "uuid": "u2"},
                },
            ],
            "sub_meta": {
                "https://sub.example.com/s": {
                    "url": "https://sub.example.com/s",
                    "upload_bytes": 1024 ** 3,
                    "download_bytes": 2 * (1024 ** 3),
                    "total_bytes": 10 * (1024 ** 3),
                    "expire_ts": 1811808000,
                    "updated_at": 1_800_000_000.0,
                    "title": "Test Sub",
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            page, owner, _tmp_data, _tmp_store = self._make_page(Path(tmp), initial)
            # sub_info label shows quota/expiry summary
            self.assertIn("Трафик: 3.0 GB / 10.0 GB (осталось 7.0 GB)", page.lbl_sub_info.text())
            self.assertIn("до 2027-06-01", page.lbl_sub_info.text())

            # When _latency_map is empty, button probes first and selects fastest
            with mock.patch.object(
                vpn_page.vpn_latency,
                "probe_nodes_latency",
                return_value={"n1": 180, "n2": 32},
            ) as m_probe:
                page.btn_pick_fastest.click()
                m_probe.assert_called_once()
                self.assertEqual(page.list.currentIndex(), 1)
                self.assertIn("Fast Node", page.status.text())
                self.assertIn("32 ms", page.status.text())
                self.assertTrue(any("Fast Node" in t[0] for t in owner.toasts))

            # Second click reuses cached _latency_map without re-probing
            page.list.setCurrentIndex(0)
            with mock.patch.object(vpn_page.vpn_latency, "probe_nodes_latency") as m_probe2:
                page.btn_pick_fastest.click()
                m_probe2.assert_not_called()
                self.assertEqual(page.list.currentIndex(), 1)

    def test_mixed_proxy_and_auto_refresh_ui_roundtrip(self) -> None:
        initial = {
            "index": 0,
            "kill_switch": True,
            "profiles": [
                {
                    "id": "v1",
                    "name": "VLESS Test",
                    "kind": "vless",
                    "node": {"type": "vless", "server": "198.51.100.10", "server_port": 443, "uuid": "u1"},
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            page1, owner, _tmp_data, tmp_store = self._make_page(Path(tmp), initial)
            self.assertFalse(page1.mixed_proxy_check.isChecked())
            self.assertEqual(page1.mixed_port_edit.text(), "10808")
            self.assertFalse(page1.mixed_lan_check.isChecked())
            self.assertFalse(page1.auto_refresh_subs_check.isChecked())

            page1.mixed_proxy_check.setChecked(True)
            page1.mixed_port_edit.setText("10809")
            page1.mixed_lan_check.setChecked(True)
            page1.auto_refresh_subs_check.setChecked(True)
            page1.save()

            # Kill switch disabled when mixed_proxy is enabled
            self.assertFalse(page1.kill_switch_check.isEnabled())

            page2, _owner2, _d2, _s2 = self._make_page(Path(tmp))
            self.assertTrue(page2.mixed_proxy_check.isChecked())
            self.assertEqual(page2.mixed_port_edit.text(), "10809")
            self.assertTrue(page2.mixed_lan_check.isChecked())
            self.assertTrue(page2.auto_refresh_subs_check.isChecked())

            # start_profile passes mixed_* kwargs, skips kill switch, invokes firewall rule, shows proxy URL
            fake_exe = Path(tmp) / "sing-box.exe"
            fake_exe.write_bytes(b"MZ")
            captured_kwargs: dict = {}

            def _fake_config(*args, **kwargs):
                captured_kwargs.update(kwargs)
                return {"inbounds": [{"type": "mixed"}], "outbounds": []}

            from zapret_gui import vpn_config as _vc
            with (
                mock.patch.object(vpn_page, "resolve_sing_box_exe", return_value=fake_exe),
                mock.patch.object(vpn_page, "config", side_effect=_fake_config),
                mock.patch.object(vpn_page.vpn_killswitch, "enable_killswitch") as m_ks,
                mock.patch.object(_vc, "ensure_vpn_mixed_firewall_rule", create=True, return_value=(True, "fw ok")) as m_fw,
                mock.patch.object(page2, "_resolve_mixed_lan_ip", return_value="192.168.1.50"),
                mock.patch.object(page2.proc, "start"),
                mock.patch.object(page2.proc, "waitForStarted", return_value=True),
            ):
                page2.start_profile(page2.profiles[0])
                self.assertTrue(captured_kwargs.get("mixed_proxy"))
                self.assertEqual(captured_kwargs.get("mixed_port"), 10809)
                self.assertTrue(captured_kwargs.get("mixed_lan"))
                m_ks.assert_not_called()
                m_fw.assert_called_once_with(10809)
                self.assertIn("192.168.1.50:10809", page2.status.text())

                page2.finish_connecting("Интерфейс VPN готов", True)
                self.assertIn("192.168.1.50:10809", page2.status.text())


if __name__ == "__main__":
    unittest.main()
