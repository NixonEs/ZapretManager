"""Unit tests for VPN mixed SOCKS5/HTTP proxy mode and LAN firewall helpers."""
from __future__ import annotations

import subprocess
import unittest
from unittest import mock

from zapret_gui import tg_lan
from zapret_gui import vpn_config as vc


def _vless_profile() -> dict:
    return vc.link(
        "vless://11111111-1111-1111-1111-111111111111@198.51.100.2:443"
        "?security=tls&sni=example.com#TestVLESS"
    )


def _wg_profile() -> dict:
    return {
        "name": "AWG-Test",
        "kind": "awg",
        "node": vc.amneziawg(
            "[Interface]\n"
            "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            "Address = 10.8.0.2/32\n"
            "MTU = 1360\n"
            "Jc = 4\n"
            "[Peer]\n"
            "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
            "Endpoint = 203.0.113.11:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
        ),
    }


class TestVpnMixedProxyConfig(unittest.TestCase):
    def test_default_config_keeps_tun_inbound_unchanged(self) -> None:
        cfg = vc.config(_vless_profile(), split=True, apps="game.exe", networks="", sites="vk.com")
        self.assertEqual(len(cfg["inbounds"]), 1)
        inbound = cfg["inbounds"][0]
        self.assertEqual(inbound["type"], "tun")
        self.assertEqual(inbound["tag"], "tun-in")
        self.assertTrue(inbound["auto_route"])
        self.assertTrue(any(r.get("action") == "hijack-dns" for r in cfg["route"]["rules"]))

    def test_mixed_proxy_local_omits_tun_hijack_dns_and_strict_route(self) -> None:
        cfg = vc.config(
            _vless_profile(),
            split=True,
            apps="game.exe",
            networks="10.0.0.0/8",
            sites="vk.com",
            mode="hybrid",
            kill_switch=True,
            mixed_proxy=True,
            mixed_lan=False,
        )
        self.assertEqual(len(cfg["inbounds"]), 1)
        inbound = cfg["inbounds"][0]
        self.assertEqual(
            inbound,
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 10808,
                "set_system_proxy": False,
            },
        )
        self.assertNotIn("strict_route", inbound)
        self.assertNotIn("mtu", inbound)
        rules = cfg["route"]["rules"]
        self.assertFalse(any(r.get("type") == "tun" for r in cfg["inbounds"]))
        self.assertFalse(any(r.get("action") == "hijack-dns" for r in rules))
        self.assertTrue(any(r.get("action") == "sniff" for r in rules))
        self.assertTrue(any(r.get("process_name") == ["game.exe"] for r in rules))
        self.assertTrue(any(r.get("domain_suffix") == ["vk.com"] for r in rules))
        self.assertTrue(any(r.get("ip_cidr") == ["10.0.0.0/8"] for r in rules))

    def test_mixed_proxy_lan_and_awg_profile_without_mtu(self) -> None:
        cfg = vc.config(
            _wg_profile(),
            split=False,
            apps="",
            networks="",
            split_dns=False,
            mixed_proxy=True,
            mixed_lan=True,
            mixed_port=10809,
        )
        inbound = cfg["inbounds"][0]
        self.assertEqual(inbound["type"], "mixed")
        self.assertEqual(inbound["listen"], "0.0.0.0")
        self.assertEqual(inbound["listen_port"], 10809)
        self.assertFalse(inbound["set_system_proxy"])
        self.assertNotIn("mtu", inbound)
        self.assertNotIn("strict_route", inbound)
        self.assertFalse(any(r.get("action") == "hijack-dns" for r in cfg["route"]["rules"]))
        self.assertEqual(cfg["dns"].get("strategy"), "ipv4_only")
        self.assertIn("endpoints", cfg)

    def test_invalid_mixed_port_raises_value_error(self) -> None:
        prof = _vless_profile()
        for bad_port in (0, 80, 1023, 65536, -1, True, False, "10808"):
            with self.subTest(port=bad_port):
                with self.assertRaises(ValueError):
                    vc.config(
                        prof,
                        split=False,
                        apps="",
                        networks="",
                        mixed_proxy=True,
                        mixed_port=bad_port,  # type: ignore[arg-type]
                    )


class TestVpnMixedFirewallHelpers(unittest.TestCase):
    def test_ensure_vpn_mixed_firewall_rule_replaces_rule(self) -> None:
        calls: list[list[str]] = []

        def _fake_netsh(args: list[str]) -> tuple[int, str, str]:
            calls.append(args)
            return 0, "Ok.", ""

        with mock.patch.object(tg_lan, "_run_netsh", side_effect=_fake_netsh):
            ok, msg = vc.ensure_vpn_mixed_firewall_rule(10809)

        self.assertTrue(ok, msg)
        self.assertIn(vc.VPN_MIXED_FIREWALL_RULE, msg)
        self.assertEqual(
            calls[0],
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={vc.VPN_MIXED_FIREWALL_RULE}",
            ],
        )
        self.assertEqual(
            calls[1],
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={vc.VPN_MIXED_FIREWALL_RULE}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                "localport=10809",
                "remoteip=localsubnet",
                "profile=private,public",
            ],
        )

    def test_ensure_vpn_mixed_firewall_rule_rejects_bad_port(self) -> None:
        with mock.patch.object(tg_lan, "_run_netsh") as m_netsh:
            ok, msg = vc.ensure_vpn_mixed_firewall_rule(80)
        self.assertFalse(ok)
        self.assertTrue(msg)
        m_netsh.assert_not_called()

    def test_ensure_vpn_mixed_firewall_rule_handles_failure_and_timeout(self) -> None:
        with mock.patch.object(tg_lan, "_run_netsh", side_effect=[(0, "", ""), (1, "", "Access denied")]):
            ok, msg = vc.ensure_vpn_mixed_firewall_rule(10808)
        self.assertFalse(ok)
        self.assertIn("Access denied", msg)

        with mock.patch.object(tg_lan, "_run_netsh", side_effect=subprocess.TimeoutExpired("netsh", 10)):
            ok_t, msg_t = vc.ensure_vpn_mixed_firewall_rule(10808)
        self.assertFalse(ok_t)
        self.assertIn("netsh", msg_t.lower())

    def test_remove_vpn_mixed_firewall_rule_en_ru_not_found_and_error(self) -> None:
        with mock.patch.object(
            tg_lan,
            "_run_netsh",
            return_value=(1, "No rules match the specified criteria.", ""),
        ) as m_en:
            ok_en, _ = vc.remove_vpn_mixed_firewall_rule()
        self.assertTrue(ok_en)
        m_en.assert_called_once_with(
            ["advfirewall", "firewall", "delete", "rule", f"name={vc.VPN_MIXED_FIREWALL_RULE}"]
        )

        with mock.patch.object(
            tg_lan,
            "_run_netsh",
            return_value=(1, "Не найдено ни одного правила, соответствующего указанным критериям.", ""),
        ):
            ok_ru, _ = vc.remove_vpn_mixed_firewall_rule()
        self.assertTrue(ok_ru)

        with mock.patch.object(tg_lan, "_run_netsh", return_value=(1, "", "Access denied")):
            ok_err, msg_err = vc.remove_vpn_mixed_firewall_rule()
        self.assertFalse(ok_err)
        self.assertIn("Access denied", msg_err)


if __name__ == "__main__":
    unittest.main()
