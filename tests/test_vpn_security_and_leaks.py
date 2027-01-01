"""Unit tests for Windows DPAPI secret storage, vpn_page encryption, and VPN leak tests."""
from __future__ import annotations

import copy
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

from zapret_gui import dpapi
from zapret_gui import leak_test


class TestDpapi(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows DPAPI requires Windows")
    def test_protect_unprotect_str_roundtrip(self) -> None:
        secret = "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443#Привет-🔐"
        protected = dpapi.protect_str(secret)
        self.assertTrue(protected.startswith("dpapi:"))
        self.assertNotIn(secret, protected)
        self.assertEqual(dpapi.unprotect_str(protected), secret)

        # Idempotent if already protected
        self.assertEqual(dpapi.protect_str(protected), protected)

    def test_empty_and_legacy_plaintext_passthrough(self) -> None:
        self.assertEqual(dpapi.protect_str(""), "")
        self.assertEqual(dpapi.unprotect_str(""), "")
        self.assertEqual(dpapi.unprotect_str("legacy-plaintext-secret"), "legacy-plaintext-secret")

    def test_invalid_dpapi_base64_raises(self) -> None:
        with self.assertRaises(ValueError):
            dpapi.unprotect_str("dpapi:!!!not-valid-base64!!!")

    @unittest.skipUnless(sys.platform == "win32", "Windows DPAPI requires Windows")
    def test_recursive_json_secrets_protection(self) -> None:
        original = {
            "index": 0,
            "route_mode": "hybrid",
            "profiles": [
                {
                    "id": "prof-1",
                    "name": "DE Node",
                    "kind": "vless",
                    "latency": 42,
                    "subscription_url": "https://sub.example.com/secret-token",
                    "node": {
                        "type": "vless",
                        "server": "de.example.com",
                        "server_port": 443,
                        "uuid": "11111111-1111-1111-1111-111111111111",
                        "password": "top-secret-password",
                        "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "preshared_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                        "token": "tok_12345",
                        "auth": "user:pass",
                        "secret": "s3cr3t",
                        "key": "k_value",
                        "raw": "raw-blob",
                        "uri": "vless://secret",
                        "link": "hy2://secret",
                        "wg_conf": "[Interface]\nPrivateKey=abc",
                        "awg_conf": "[Interface]\nJc=4",
                        "ovpn_conf": "client\nremote 1.2.3.4",
                        "config": "inline-config",
                    },
                }
            ],
        }
        snapshot = copy.deepcopy(original)

        protected = dpapi.protect_json_secrets(original)
        # Original in-memory dict must not be mutated
        self.assertEqual(original, snapshot)

        # Non-secret metadata remains plaintext
        prof_enc = protected["profiles"][0]
        self.assertEqual(prof_enc["id"], "prof-1")
        self.assertEqual(prof_enc["name"], "DE Node")
        self.assertEqual(prof_enc["kind"], "vless")
        self.assertEqual(prof_enc["latency"], 42)
        self.assertEqual(prof_enc["node"]["server"], "de.example.com")
        self.assertEqual(prof_enc["node"]["server_port"], 443)

        # All sensitive fields are encrypted
        self.assertTrue(prof_enc["subscription_url"].startswith("dpapi:"))
        for sensitive_field in (
            "uuid",
            "password",
            "private_key",
            "preshared_key",
            "token",
            "auth",
            "secret",
            "key",
            "raw",
            "uri",
            "link",
            "wg_conf",
            "awg_conf",
            "ovpn_conf",
            "config",
        ):
            val = prof_enc["node"][sensitive_field]
            self.assertTrue(val.startswith("dpapi:"), f"{sensitive_field} should be encrypted")
            self.assertNotEqual(val, original["profiles"][0]["node"][sensitive_field])

        # Roundtrip decrypts back to exact original
        restored = dpapi.unprotect_json_secrets(protected)
        self.assertEqual(restored, original)

        # Legacy plaintext JSON passes through unchanged
        self.assertEqual(dpapi.unprotect_json_secrets(original), original)

    def test_restrict_path_acl_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tmp_file = tmp_dir / "secret.txt"
            tmp_file.write_text("hello", encoding="utf-8")

            calls: list[list[str]] = []

            def _fake_run(cmd, **kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="processed 1 files\n", stderr="")

            with mock.patch.object(dpapi.subprocess, "run", side_effect=_fake_run):
                ok_dir, _ = dpapi.restrict_path_acl(tmp_dir)
                ok_file, _ = dpapi.restrict_path_acl(tmp_file)
                ok_missing, _ = dpapi.restrict_path_acl(tmp_dir / "missing.txt")

            self.assertTrue(ok_dir)
            self.assertTrue(ok_file)
            self.assertFalse(ok_missing)
            self.assertEqual(len(calls), 2)
            self.assertIn("/inheritance:r", calls[0])
            self.assertIn("*S-1-5-18:(OI)(CI)F", calls[0])
            self.assertIn("*S-1-5-18:F", calls[1])

    def test_secure_delete_file_overwrites_zeros_before_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "creds.tmp"
            payload = b"myuser\nsupersecretpassword\n"
            target.write_bytes(payload)

            observed_before_unlink: list[bytes] = []
            orig_unlink = Path.unlink

            def _spy_unlink(self_path: Path, *args, **kwargs):
                if self_path == target and self_path.exists():
                    observed_before_unlink.append(self_path.read_bytes())
                return orig_unlink(self_path, *args, **kwargs)

            with mock.patch.object(Path, "unlink", _spy_unlink):
                dpapi.secure_delete_file(target)

            self.assertFalse(target.exists())
            self.assertEqual(len(observed_before_unlink), 1)
            self.assertEqual(observed_before_unlink[0], b"\x00" * len(payload))

            # Missing file and None are safely ignored
            dpapi.secure_delete_file(target)
            dpapi.secure_delete_file(None)


class TestVpnPageSecurityIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        cls._app = QApplication.instance() or QApplication([])

    @unittest.skipUnless(sys.platform == "win32", "Windows DPAPI requires Windows")
    def test_vpn_page_save_load_encryption_roundtrip_and_credential_cleanup(self) -> None:
        from PySide6.QtWidgets import QProgressBar, QPushButton
        from zapret_gui import vpn_page

        class _DummyOwner:
            def __init__(self) -> None:
                self.vpn_start_progress = QProgressBar()
                self.logs: list[str] = []

            def log(self, msg: str) -> None:
                self.logs.append(msg)

            def show_toast(self, *_args, **_kwargs) -> None:
                pass

            def _sync_tray_menu(self) -> None:
                pass

        with tempfile.TemporaryDirectory() as tmp:
            tmp_data = Path(tmp) / "vpn"
            tmp_store = tmp_data / "profiles.json"
            tmp_data.mkdir(parents=True, exist_ok=True)

            legacy_doc = {
                "index": 0,
                "route_mode": "full",
                "profiles": [
                    {
                        "id": "p-vless",
                        "name": "Legacy VLESS",
                        "kind": "vless",
                        "node": {
                            "type": "vless",
                            "server": "198.51.100.10",
                            "server_port": 443,
                            "uuid": "22222222-2222-2222-2222-222222222222",
                        },
                    },
                    {
                        "id": "p-wg",
                        "name": "Legacy WG",
                        "kind": "wireguard",
                        "node": {
                            "type": "wireguard",
                            "mtu": 1280,
                            "private_key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
                            "peers": [{"address": "203.0.113.5", "port": 51820}],
                        },
                    },
                ],
            }
            tmp_store.write_text(json.dumps(legacy_doc), encoding="utf-8")

            with (
                mock.patch.object(vpn_page, "DATA", tmp_data),
                mock.patch.object(vpn_page, "STORE", tmp_store),
                mock.patch.object(vpn_page, "LEGACY_DATA", Path(tmp) / "legacy_nonexistent"),
                mock.patch.object(vpn_page.dpapi, "restrict_path_acl", return_value=(True, "ok")) as m_acl,
            ):
                owner = _DummyOwner()
                home_btn = QPushButton()
                page1 = vpn_page.VpnPage(owner, home_btn)

                # Legacy plaintext profiles loaded transparently
                self.assertEqual(len(page1.profiles), 2)
                self.assertEqual(page1.profiles[0]["node"]["uuid"], "22222222-2222-2222-2222-222222222222")
                self.assertEqual(
                    page1.profiles[1]["node"]["private_key"],
                    "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
                )
                self.assertGreaterEqual(m_acl.call_count, 1)

                # Saving encrypts secrets on disk without mutating in-memory profiles
                page1.save()
                self.assertEqual(page1.profiles[0]["node"]["uuid"], "22222222-2222-2222-2222-222222222222")

                on_disk = json.loads(tmp_store.read_text(encoding="utf-8"))
                self.assertTrue(on_disk["profiles"][0]["node"]["uuid"].startswith("dpapi:"))
                self.assertTrue(on_disk["profiles"][1]["node"]["private_key"].startswith("dpapi:"))
                self.assertEqual(on_disk["profiles"][0]["name"], "Legacy VLESS")
                self.assertEqual(on_disk["profiles"][0]["node"]["server"], "198.51.100.10")

                # Loading a new VpnPage decrypts seamlessly
                page2 = vpn_page.VpnPage(owner, QPushButton())
                self.assertEqual(page2.profiles[0]["node"]["uuid"], "22222222-2222-2222-2222-222222222222")
                self.assertEqual(
                    page2.profiles[1]["node"]["private_key"],
                    "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
                )

                # OpenVPN credential file cleanup calls secure_delete_file
                cred_file = tmp_data / "ovpn_cred.tmp"
                cred_file.write_text("user\npass\n", encoding="utf-8")
                page2.credential_file = cred_file
                with mock.patch.object(
                    vpn_page.dpapi, "secure_delete_file", wraps=dpapi.secure_delete_file
                ) as m_sec_del:
                    page2.clear_credentials()
                m_sec_del.assert_called_once_with(cred_file)
                self.assertIsNone(page2.credential_file)
                self.assertFalse(cred_file.exists())

                page1.deleteLater()
                page2.deleteLater()


class _FakeHttpResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class TestVpnLeakTest(unittest.TestCase):
    def test_clean_vpn_no_leaks(self) -> None:
        def _fake_urlopen(req, timeout=5.0):
            url = req.full_url
            if "ipwho.is" in url:
                return _FakeHttpResp(
                    json.dumps(
                        {
                            "success": True,
                            "ip": "185.220.101.5",
                            "country": "Netherlands",
                            "connection": {"isp": "Cloudflare Warp"},
                        }
                    ).encode("utf-8")
                )
            if "api6.ipify.org" in url:
                raise urllib.error.URLError("IPv6 unreachable")
            raise AssertionError(f"Unexpected URL: {url}")

        ipconfig_ru = (
            "Настройка протокола IP для Windows\r\n\r\n"
            "Адаптер Ethernet ZapretManager:\r\n"
            "   DNS-серверы. . . . . . . . . . . : 172.29.252.1\r\n"
            "                                       94.140.14.14\r\n"
        ).encode("cp866")

        with (
            mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen),
            mock.patch.object(
                leak_test.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=ipconfig_ru, stderr=b""),
            ),
        ):
            res = leak_test.run_vpn_leak_test(timeout=3.0)

        self.assertTrue(res.ok)
        self.assertEqual(res.error, "")
        self.assertEqual(res.ipv4, "185.220.101.5")
        self.assertEqual(res.ipv6, "")
        self.assertEqual(res.country, "Netherlands")
        self.assertEqual(res.isp, "Cloudflare Warp")
        self.assertEqual(res.dns_servers, ["172.29.252.1", "94.140.14.14"])
        self.assertFalse(res.ipv6_leaked)
        self.assertFalse(res.dns_leaked)
        self.assertIn("Утечек не обнаружено", res.summary)
        self.assertTrue(len(res.details) >= 3)

    def test_ipv6_and_dns_leak_detected(self) -> None:
        def _fake_urlopen(req, timeout=5.0):
            url = req.full_url
            if "ipwho.is" in url:
                return _FakeHttpResp(
                    json.dumps(
                        {
                            "success": True,
                            "ip": "203.0.113.42",
                            "country": "Germany",
                            "connection": {"isp": "Example VPN"},
                        }
                    ).encode("utf-8")
                )
            if "api6.ipify.org" in url:
                return _FakeHttpResp(json.dumps({"ip": "2001:db8:abcd::10"}).encode("utf-8"))
            raise AssertionError(f"Unexpected URL: {url}")

        ipconfig_en = (
            "Windows IP Configuration\r\n\r\n"
            "Ethernet adapter Ethernet:\r\n"
            "   DNS Servers . . . . . . . . . . . : 192.168.1.1\r\n"
            "                                       77.88.8.8\r\n"
        ).encode("utf-8")

        with (
            mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen),
            mock.patch.object(
                leak_test.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=ipconfig_en, stderr=b""),
            ),
        ):
            res = leak_test.run_vpn_leak_test(timeout=3.0)

        self.assertTrue(res.ok)
        self.assertEqual(res.ipv4, "203.0.113.42")
        self.assertEqual(res.ipv6, "2001:db8:abcd::10")
        self.assertTrue(res.ipv6_leaked)
        self.assertTrue(res.dns_leaked)
        self.assertEqual(res.dns_servers, ["192.168.1.1", "77.88.8.8"])
        self.assertIn("IPv6", res.summary)
        self.assertIn("DNS", res.summary)

    def test_ipv4_fallback_and_total_failure(self) -> None:
        def _fallback_urlopen(req, timeout=5.0):
            url = req.full_url
            if "ipwho.is" in url:
                raise urllib.error.URLError("timeout")
            if "api.ipify.org" in url:
                return _FakeHttpResp(json.dumps({"ip": "198.51.100.77"}).encode("utf-8"))
            if "api6.ipify.org" in url:
                raise urllib.error.URLError("no v6")
            raise AssertionError(f"Unexpected URL: {url}")

        with (
            mock.patch("urllib.request.urlopen", side_effect=_fallback_urlopen),
            mock.patch.object(leak_test, "_get_system_dns_servers", return_value=[]),
        ):
            res = leak_test.run_vpn_leak_test(timeout=2.0)

        self.assertTrue(res.ok)
        self.assertEqual(res.ipv4, "198.51.100.77")
        self.assertIsNone(res.dns_leaked)
        self.assertFalse(res.ipv6_leaked)

        with (
            mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")),
            mock.patch.object(leak_test, "_get_system_dns_servers", return_value=[]),
        ):
            res_fail = leak_test.run_vpn_leak_test(timeout=1.0)

        self.assertFalse(res_fail.ok)
        self.assertEqual(res_fail.ipv4, "")
        self.assertTrue(bool(res_fail.error))


if __name__ == "__main__":
    unittest.main()
