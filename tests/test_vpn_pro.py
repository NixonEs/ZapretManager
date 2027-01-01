"""Comprehensive tests for VPN Pro features (v3.2.0)."""
from __future__ import annotations

import base64
import io
import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from zapret_gui import vpn_config as vc
from zapret_gui import vpn_killswitch as ks
from zapret_gui import vpn_latency as lat
from zapret_gui import warp_client as warp

SING_BOX_EXE = (
    Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
    / "ZapretManager"
    / "vpn"
    / "bin"
    / "sing-box.exe"
)


def _sing_box_check(cfg: dict) -> tuple[int, str]:
    fd, tmp_path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        proc = subprocess.run(
            [str(SING_BOX_EXE), "check", "-c", tmp_path],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, (proc.stderr or proc.stdout or "").strip()
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


class TestProtocolParsing(unittest.TestCase):
    def test_vmess_link(self) -> None:
        raw_json = {
            "v": "2",
            "ps": "VMess Edge",
            "add": "vm.example.com",
            "port": "8443",
            "id": "11111111-1111-1111-1111-111111111111",
            "aid": "0",
            "scy": "chacha20-poly1305",
            "net": "ws",
            "type": "none",
            "host": "cdn.example.com",
            "path": "/vmws",
            "tls": "tls",
            "sni": "sni.example.com",
            "fp": "chrome",
            "alpn": "h2,http/1.1",
        }
        b64 = base64.b64encode(json.dumps(raw_json).encode("utf-8")).decode("ascii").rstrip("=")
        prof = vc.link(f"vmess://{b64}")
        self.assertEqual(prof["name"], "VMess Edge")
        self.assertEqual(prof["kind"], "vmess")
        node = prof["node"]
        self.assertEqual(node["type"], "vmess")
        self.assertEqual(node["server"], "vm.example.com")
        self.assertEqual(node["server_port"], 8443)
        self.assertEqual(node["alter_id"], 0)
        self.assertEqual(node["security"], "chacha20-poly1305")
        self.assertEqual(node["transport"]["type"], "ws")
        self.assertEqual(node["transport"]["path"], "/vmws")
        self.assertEqual(node["transport"]["headers"]["Host"], "cdn.example.com")
        self.assertEqual(node["tls"]["server_name"], "sni.example.com")
        self.assertEqual(node["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(node["tls"]["alpn"], ["h2", "http/1.1"])

    def test_trojan_links(self) -> None:
        p_grpc = vc.link(
            "trojan://s3cr3t@tr.example.com:443?sni=tr-sni.example.com&fp=firefox"
            "&alpn=h2&type=grpc&serviceName=mygrpc#Trojan%20gRPC"
        )
        self.assertEqual(p_grpc["name"], "Trojan gRPC")
        self.assertEqual(p_grpc["kind"], "trojan")
        self.assertEqual(p_grpc["node"]["password"], "s3cr3t")
        self.assertEqual(p_grpc["node"]["transport"], {"type": "grpc", "service_name": "mygrpc"})
        self.assertEqual(p_grpc["node"]["tls"]["utls"]["fingerprint"], "firefox")

        p_hu = vc.link(
            "trojan://pw@tr2.example.com:443?type=httpupgrade&host=h.example.com&path=/up#HU"
        )
        self.assertEqual(
            p_hu["node"]["transport"],
            {"type": "httpupgrade", "host": "h.example.com", "path": "/up"},
        )

    def test_shadowsocks_sip002_and_legacy(self) -> None:
        creds = base64.urlsafe_b64encode(b"aes-256-gcm:my-pass").decode("ascii").rstrip("=")
        sip002 = vc.link(f"ss://{creds}@ss.example.com:8388#SS%20SIP002")
        self.assertEqual(sip002["name"], "SS SIP002")
        self.assertEqual(sip002["kind"], "shadowsocks")
        self.assertEqual(sip002["node"]["method"], "aes-256-gcm")
        self.assertEqual(sip002["node"]["password"], "my-pass")
        self.assertEqual(sip002["node"]["server_port"], 8388)

        legacy_raw = base64.b64encode(b"chacha20-ietf-poly1305:legpw@legacy.example.com:9000").decode("ascii")
        legacy = vc.link(f"ss://{legacy_raw}#SS%20Legacy")
        self.assertEqual(legacy["name"], "SS Legacy")
        self.assertEqual(legacy["node"]["method"], "chacha20-ietf-poly1305")
        self.assertEqual(legacy["node"]["password"], "legpw")
        self.assertEqual(legacy["node"]["server"], "legacy.example.com")
        self.assertEqual(legacy["node"]["server_port"], 9000)

    def test_tuic_link(self) -> None:
        prof = vc.link(
            "tuic://11111111-1111-1111-1111-111111111111:tuicpw@tuic.example.com:443"
            "?congestion_control=bbr&alpn=h3&sni=t-sni.example.com&udp_relay_mode=native#TUIC1"
        )
        self.assertEqual(prof["name"], "TUIC1")
        self.assertEqual(prof["kind"], "tuic")
        node = prof["node"]
        self.assertEqual(node["uuid"], "11111111-1111-1111-1111-111111111111")
        self.assertEqual(node["password"], "tuicpw")
        self.assertEqual(node["congestion_control"], "bbr")
        self.assertEqual(node["udp_relay_mode"], "native")
        self.assertEqual(node["tls"]["alpn"], ["h3"])
        self.assertEqual(node["tls"]["server_name"], "t-sni.example.com")

    def test_vless_httpupgrade_and_xhttp(self) -> None:
        p_hu = vc.link(
            "vless://11111111-1111-1111-1111-111111111111@v.example.com:443"
            "?type=httpupgrade&host=cdn.example.com&path=/upg&security=tls&sni=cdn.example.com#VLESS-HU"
        )
        self.assertEqual(
            p_hu["node"]["transport"],
            {"type": "httpupgrade", "host": "cdn.example.com", "path": "/upg"},
        )

        p_xh = vc.link(
            "vless://11111111-1111-1111-1111-111111111111@v.example.com:443"
            "?type=xhttp&host=cdn.example.com&path=/xh&mode=packet-up&security=tls&sni=cdn.example.com#VLESS-XH"
        )
        self.assertEqual(
            p_xh["node"]["transport"],
            {"type": "xhttp", "host": "cdn.example.com", "path": "/xh", "mode": "packet-up"},
        )

    def test_hysteria2_mport(self) -> None:
        prof = vc.link(
            "hy2://pw@hy.example.com:443?sni=hy.example.com&mport=20000-40000,50000-50010&obfs=salamander&obfs-password=op#Hy2"
        )
        self.assertEqual(prof["kind"], "hysteria2")
        self.assertEqual(prof["node"]["server_ports"], ["20000:40000", "50000:50010"])
        self.assertEqual(prof["node"]["obfs"]["type"], "salamander")

        with self.assertRaises(ValueError):
            vc.link("hy2://pw@hy.example.com:443?mport=50000-40000")


class TestMultiImport(unittest.TestCase):
    def test_wireguard_and_awg_conf(self) -> None:
        conf = (
            "# Home AWG\n"
            "[Interface]\n"
            "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            "Address = 10.7.0.2/32\n"
            "MTU = 1360\n"
            "Jc = 4\n"
            "[Peer]\n"
            "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
            "Endpoint = 203.0.113.10:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
        )
        profs, skipped = vc.parse_multi_import(conf)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(profs), 1)
        self.assertEqual(profs[0]["name"], "Home AWG")
        self.assertEqual(profs[0]["kind"], "awg")
        self.assertEqual(profs[0]["node"]["jc"], 4)

    def test_singbox_json(self) -> None:
        doc = {
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "vless", "tag": "EU-1", "server": "eu.example.com", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
                {"type": "trojan", "tag": "US-1", "server": "us.example.com", "server_port": 443, "password": "pw"},
                {"type": "unknown_proto", "tag": "skip-me"},
            ]
        }
        profs, skipped = vc.parse_multi_import(json.dumps(doc))
        self.assertEqual(len(profs), 2)
        self.assertEqual(skipped, 1)
        self.assertEqual(profs[0]["name"], "EU-1")
        self.assertEqual(profs[0]["node"]["tag"], "vpn")
        self.assertEqual(profs[1]["kind"], "trojan")

    def test_clash_yaml_block_and_flow(self) -> None:
        yaml_text = (
            "mixed-port: 7890\n"
            "proxies:\n"
            "  - name: VLESS-DE\n"
            "    type: vless\n"
            "    server: de.example.com\n"
            "    port: 443\n"
            "    uuid: 11111111-1111-1111-1111-111111111111\n"
            "    tls: true\n"
            "    servername: de.example.com\n"
            "    network: ws\n"
            "    ws-opts:\n"
            "      path: /ws\n"
            "      headers:\n"
            "        Host: cdn.de.example.com\n"
            "  - {name: SS-NL, type: ss, server: nl.example.com, port: 8388, cipher: aes-256-gcm, password: secret}\n"
            "  - name: HY2-FI\n"
            "    type: hysteria2\n"
            "    server: fi.example.com\n"
            "    port: 443\n"
            "    password: hy2pw\n"
            "    sni: fi.example.com\n"
            "  - name: WG-CH\n"
            "    type: wireguard\n"
            "    server: 198.51.100.5\n"
            "    port: 51820\n"
            "    ip: 10.0.0.2\n"
            "    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
            "    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            "  - {name: Bad, type: unsupported, server: bad.example.com, port: 1234}\n"
            "proxy-groups:\n"
            "  - name: AUTO\n"
        )
        profs, skipped = vc.parse_multi_import(yaml_text)
        self.assertEqual(skipped, 1)
        self.assertEqual([p["kind"] for p in profs], ["vless", "shadowsocks", "hysteria2", "wireguard"])
        self.assertEqual(profs[0]["node"]["transport"]["type"], "ws")
        self.assertEqual(profs[0]["node"]["transport"]["path"], "/ws")
        self.assertEqual(profs[1]["name"], "SS-NL")
        self.assertEqual(profs[3]["node"]["peers"][0]["port"], 51820)

    def test_base64_and_mixed_links(self) -> None:
        mixed = "\n".join([
            "vless://11111111-1111-1111-1111-111111111111@a.example.com:443#V1",
            "trojan://pw@b.example.com:443#T1",
            "bad://nope",
            "tuic://11111111-1111-1111-1111-111111111111:pw@c.example.com:443#TU1",
        ])
        profs_plain, skipped_plain = vc.parse_multi_import(mixed)
        self.assertEqual([p["kind"] for p in profs_plain], ["vless", "trojan", "tuic"])
        self.assertEqual(skipped_plain, 1)

        b64 = base64.b64encode(mixed.encode("utf-8")).decode("ascii")
        profs_b64, skipped_b64 = vc.parse_multi_import(b64)
        self.assertEqual(len(profs_b64), 3)
        self.assertEqual(skipped_b64, 1)

    def test_adblock_rule_sets_dict(self) -> None:
        for key in ("adguard", "oisd", "hagezi"):
            self.assertIn(key, vc.ADBLOCK_RULE_SETS)
            self.assertTrue(vc.ADBLOCK_RULE_SETS[key].startswith("https://"))
            self.assertTrue(vc.ADBLOCK_RULE_SETS[key].endswith(".srs"))


class TestSingBoxSchemaVerification(unittest.TestCase):
    @unittest.skipUnless(SING_BOX_EXE.exists(), "sing-box.exe not available")
    def test_all_protocols_modes_dns_and_adblock(self) -> None:
        wg_prof = {
            "name": "WG",
            "kind": "wireguard",
            "node": vc.wireguard(
                "[Interface]\n"
                "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                "Address = 10.7.0.2/32\n"
                "MTU = 1280\n"
                "[Peer]\n"
                "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
                "Endpoint = 203.0.113.10:51820\n"
                "AllowedIPs = 0.0.0.0/0\n"
            ),
        }
        awg_prof = {
            "name": "AWG",
            "kind": "awg",
            "node": vc.amneziawg(
                "[Interface]\n"
                "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                "Address = 10.8.0.2/32\n"
                "MTU = 1360\n"
                "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 25\n"
                "H1 = 1001\nH2 = 1002\nH3 = 1003\nH4 = 1004\n"
                "[Peer]\n"
                "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
                "Endpoint = 203.0.113.11:51820\n"
                "AllowedIPs = 0.0.0.0/0\n"
            ),
        }
        vmess_b64 = base64.b64encode(
            json.dumps({
                "ps": "VM", "add": "198.51.100.1", "port": 443,
                "id": "11111111-1111-1111-1111-111111111111", "aid": 0,
                "net": "ws", "path": "/ws", "host": "vm.example.com", "tls": "tls",
            }).encode("utf-8")
        ).decode("ascii")
        ss_creds = base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode("ascii").rstrip("=")

        profiles = [
            wg_prof,
            awg_prof,
            vc.link("vless://11111111-1111-1111-1111-111111111111@198.51.100.2:443?type=httpupgrade&host=ex.com&path=/hu&security=tls&sni=ex.com#VHU"),
            vc.link("vless://11111111-1111-1111-1111-111111111111@198.51.100.2:443?type=xhttp&host=ex.com&path=/xh&mode=auto&security=tls&sni=ex.com#VXH"),
            vc.link(f"vmess://{vmess_b64}"),
            vc.link("trojan://pw@198.51.100.3:443?sni=tr.example.com&type=grpc&serviceName=svc#TR"),
            vc.link(f"ss://{ss_creds}@198.51.100.4:8388#SS"),
            vc.link("tuic://11111111-1111-1111-1111-111111111111:pw@198.51.100.5:443?congestion_control=bbr&alpn=h3&sni=t.example.com&udp_relay_mode=native#TUIC"),
            vc.link("hy2://pw@198.51.100.6:443?sni=hy.example.com&mport=20000-40000#HY2"),
        ]

        for prof in profiles:
            cfg = vc.config(
                prof,
                split=True,
                apps="game.exe",
                networks="10.0.0.0/8",
                sites="gosuslugi.ru, vk.com",
                mode="hybrid",
                adguard=True,
                split_dns=True,
                adblock=True,
                adblock_lists=("adguard", "oisd", "hagezi"),
                adblock_whitelist=("analytics.allowed.example",),
                kill_switch=True,
            )
            rc, out = _sing_box_check(cfg)
            self.assertEqual(rc, 0, f"sing-box check failed for {prof['name']} ({prof['kind']}): {out}")
            self.assertTrue(cfg["inbounds"][0].get("strict_route"))
            self.assertEqual(cfg["dns"]["final"], "adguard")
            self.assertEqual(len(cfg["route"]["rule_set"]), 3)
            self.assertEqual(cfg["dns"]["rules"][0]["domain_suffix"], ["analytics.allowed.example"])
            self.assertEqual(cfg["dns"]["rules"][1]["action"], "reject")

        vless_base = profiles[2]
        for mode in ("full", "hybrid", "list"):
            for adguard in (False, True):
                for split_dns in (False, True):
                    for adblock in (False, True):
                        cfg = vc.config(
                            vless_base,
                            split=True,
                            apps="",
                            networks="",
                            sites="example.ru",
                            mode=mode,
                            force_sites="forced.example.com",
                            adguard=adguard,
                            split_dns=split_dns,
                            adblock=adblock,
                            adblock_lists=("adguard",),
                            adblock_whitelist=("ok.example.com",) if adblock else (),
                        )
                        rc, out = _sing_box_check(cfg)
                        self.assertEqual(
                            rc, 0,
                            f"Failed mode={mode} adguard={adguard} split_dns={split_dns} adblock={adblock}: {out}",
                        )
                        if adguard:
                            self.assertEqual(cfg["dns"]["final"], "adguard")
                        elif split_dns:
                            expected_final = "local" if mode == "list" else "vpn-dns"
                            self.assertEqual(cfg["dns"]["final"], expected_final)


class TestWarpClient(unittest.TestCase):
    def test_x25519_rfc7748_vector(self) -> None:
        # RFC 7748 Section 6.1 test vector
        alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        alice_pub_expected = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        basepoint = (9).to_bytes(32, "little")
        self.assertEqual(warp.x25519(alice_priv, basepoint), alice_pub_expected)

        bob_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        shared_expected = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        self.assertEqual(warp.x25519(bob_priv, alice_pub_expected), shared_expected)

    def test_generate_x25519_keypair_clamping(self) -> None:
        priv_b64, pub_b64 = warp.generate_x25519_keypair()
        priv = base64.b64decode(priv_b64)
        pub = base64.b64decode(pub_b64)
        self.assertEqual(len(priv), 32)
        self.assertEqual(len(pub), 32)
        self.assertEqual(priv[0] & 7, 0)
        self.assertEqual(priv[31] & 128, 0)
        self.assertEqual(priv[31] & 64, 64)
        self.assertEqual(warp.x25519(priv, (9).to_bytes(32, "little")), pub)

    def test_register_cloudflare_warp_mocked(self) -> None:
        fake_response = json.dumps({
            "config": {
                "peers": [
                    {
                        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                        "endpoint": {"host": "engage.cloudflareclient.com:2408"},
                    }
                ],
                "interface": {
                    "addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8a1::1"}
                },
            }
        }).encode("utf-8")

        class _FakeResp(io.BytesIO):
            def __enter__(self):
                return self
            def __exit__(self, *args):
                self.close()

        captured = {}
        def _fake_urlopen(req, timeout=12.0):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return _FakeResp(fake_response)

        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            ok, profile, msg = warp.register_cloudflare_warp()

        self.assertTrue(ok, msg)
        self.assertEqual(captured["url"], "https://api.cloudflareclient.com/v0a2158/reg")
        self.assertEqual(captured["body"]["type"], "Android")
        self.assertEqual(captured["body"]["model"], "PC")
        self.assertEqual(profile["name"], "Cloudflare WARP")
        self.assertEqual(profile["kind"], "wireguard")
        node = profile["node"]
        self.assertEqual(node["type"], "wireguard")
        self.assertEqual(node["tag"], "vpn")
        self.assertEqual(node["mtu"], 1280)
        self.assertEqual(node["address"], ["172.16.0.2/32", "2606:4700:110:8a1::1/128"])
        self.assertEqual(node["peers"][0]["address"], "engage.cloudflareclient.com")
        self.assertEqual(node["peers"][0]["port"], 2408)
        self.assertEqual(node["peers"][0]["allowed_ips"], ["0.0.0.0/0", "::/0"])


class TestKillSwitch(unittest.TestCase):
    def test_validation_rejects_bad_inputs(self) -> None:
        with mock.patch.object(ks.subprocess, "run") as m_run:
            ok, msg = ks.enable_killswitch(["not-an-ip"], "ZapretManager")
            self.assertFalse(ok)
            self.assertIn("IP", msg)
            ok2, msg2 = ks.enable_killswitch(["198.51.100.1"], "bad;iface")
            self.assertFalse(ok2)
            self.assertIn("TUN", msg2)
            ok3, msg3 = ks.enable_killswitch([], "ZapretManager")
            self.assertFalse(ok3)
            self.assertIn("IP", msg3)
            m_run.assert_not_called()

    def test_enable_disable_and_status_commands(self) -> None:
        calls: list[list[str]] = []

        def _fake_run(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

        with mock.patch.object(ks.subprocess, "run", side_effect=_fake_run):
            ok, msg = ks.enable_killswitch(["203.0.113.5", "198.51.100.0/24"], "ZapretManager")
            self.assertTrue(ok, msg)
            self.assertTrue(ks.is_killswitch_active())

        add_cmds = [c for c in calls if "add" in c]
        self.assertTrue(any("name=ZapretManager_KillSwitch_AllowLoopback" in c for c in add_cmds))
        self.assertTrue(any("name=ZapretManager_KillSwitch_AllowLAN" in c for c in add_cmds))
        self.assertTrue(any("name=ZapretManager_KillSwitch_AllowDHCP" in c for c in add_cmds))
        self.assertTrue(any("name=ZapretManager_KillSwitch_AllowServer_0" in c and "remoteip=203.0.113.5/32" in c for c in add_cmds))
        self.assertTrue(any("name=ZapretManager_KillSwitch_AllowServer_1" in c and "remoteip=198.51.100.0/24" in c for c in add_cmds))
        self.assertTrue(any("name=ZapretManager_KillSwitch_BlockOutboundPublic_LAN" in c and "action=block" in c for c in add_cmds))
        self.assertTrue(any("name=ZapretManager_KillSwitch_BlockOutboundPublic_Wireless" in c and "action=block" in c for c in add_cmds))

        # Verify blocked CIDRs exclude VPN server IPs (Windows Firewall blocks override allows!)
        block_cmd = next(c for c in add_cmds if "name=ZapretManager_KillSwitch_BlockOutboundPublic_LAN" in c)
        rem_arg = next(a for a in block_cmd if a.startswith("remoteip="))
        import ipaddress
        blocked_nets = [ipaddress.ip_network(x) for x in rem_arg.split("=", 1)[1].split(",")]
        for allowed_ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "203.0.113.5", "198.51.100.42"):
            ip_obj = ipaddress.ip_address(allowed_ip)
            self.assertFalse(any(ip_obj in n for n in blocked_nets if n.version == 4), f"{allowed_ip} must not be blocked")

        calls.clear()
        with mock.patch.object(ks.subprocess, "run", side_effect=_fake_run):
            ok_d, _ = ks.disable_killswitch()
            self.assertTrue(ok_d)
        self.assertTrue(any("delete" in c and "name=ZapretManager_KillSwitch_AllowLoopback" in c for c in calls))
        self.assertTrue(any("delete" in c and "name=ZapretManager_KillSwitch_BlockOutboundPublic_LAN" in c for c in calls))

    def test_elevation_error_reported(self) -> None:
        def _denied(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 1, stdout="The requested operation requires elevation.\n", stderr="")

        with mock.patch.object(ks.subprocess, "run", side_effect=_denied):
            ok, msg = ks.enable_killswitch(["203.0.113.5"])
        self.assertFalse(ok)
        self.assertIn("администратор", msg.lower())

    def test_blocked_cidrs_netsh_safe(self) -> None:
        import ipaddress

        calls: list[list[str]] = []

        def _fake_run(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

        with mock.patch.object(ks.subprocess, "run", side_effect=_fake_run):
            ok, msg = ks.enable_killswitch(["203.0.113.5"], "ZapretManager")
            self.assertTrue(ok, msg)

        add_cmds = [c for c in calls if "add" in c]
        loopback_cmd = next(c for c in add_cmds if "name=ZapretManager_KillSwitch_AllowLoopback" in c)
        loopback_rem = next(a for a in loopback_cmd if a.startswith("remoteip=")).split("=", 1)[1]
        self.assertEqual(loopback_rem, "127.0.0.0/8")

        for rname in (
            "name=ZapretManager_KillSwitch_BlockOutboundPublic_LAN",
            "name=ZapretManager_KillSwitch_BlockOutboundPublic_Wireless",
        ):
            cmd = next(c for c in add_cmds if rname in c)
            rem = next(a for a in cmd if a.startswith("remoteip=")).split("=", 1)[1]
            cidrs = rem.split(",")
            self.assertNotIn("0.0.0.0/8", cidrs)
            self.assertLess(len(cidrs), 120)
            self.assertLess(len(rem), 1500)
            for c_str in cidrs:
                self.assertEqual(ipaddress.ip_network(c_str).version, 4)

        for rname in (
            "name=ZapretManager_KillSwitch_BlockOutboundPublic_LAN_v6",
            "name=ZapretManager_KillSwitch_BlockOutboundPublic_Wireless_v6",
        ):
            cmd = next(c for c in add_cmds if rname in c)
            rem = next(a for a in cmd if a.startswith("remoteip=")).split("=", 1)[1]
            self.assertEqual(rem, "2000::/3")
            self.assertNotIn("::/128", rem)

        v6_with_srv = ks._compute_blocked_cidrs_v6([ipaddress.ip_network("2001:db8::1/128")])
        v6_nets = [ipaddress.ip_network(x) for x in v6_with_srv.split(",")]
        self.assertFalse(any(ipaddress.ip_address("2001:db8::1") in n for n in v6_nets))
        self.assertFalse(any(str(n) == "::/128" for n in v6_nets))

        calls.clear()
        with mock.patch.object(ks.subprocess, "run", side_effect=_fake_run):
            ok_d, _ = ks.disable_killswitch()
            self.assertTrue(ok_d)
        self.assertTrue(
            any("delete" in c and "name=ZapretManager_KillSwitch_BlockOutboundPublic_LAN_v6" in c for c in calls)
        )
        self.assertTrue(
            any("delete" in c and "name=ZapretManager_KillSwitch_BlockOutboundPublic_Wireless_v6" in c for c in calls)
        )


class TestLatencyProbing(unittest.TestCase):
    def test_tcp_loopback_and_unreachable(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        open_port = srv.getsockname()[1]

        stop_ev = threading.Event()
        def _accept_loop():
            srv.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    conn, _ = srv.accept()
                    conn.close()
                except OSError:
                    continue

        th = threading.Thread(target=_accept_loop, daemon=True)
        th.start()
        try:
            closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            closed_sock.bind(("127.0.0.1", 0))
            closed_port = closed_sock.getsockname()[1]
            closed_sock.close()

            p_open = {"id": "n-open", "name": "Open", "kind": "vless", "node": {"type": "vless", "server": "127.0.0.1", "server_port": open_port}}
            p_closed = {"id": "n-closed", "name": "Closed", "kind": "trojan", "node": {"type": "trojan", "server": "127.0.0.1", "server_port": closed_port}}
            p_wg = {"name": "WG-Local", "kind": "wireguard", "node": {"type": "wireguard", "peers": [{"address": "127.0.0.1", "port": 51820}]}}

            res = lat.probe_node_latency(p_open, timeout=1.5)
            self.assertIsInstance(res, int)
            self.assertGreaterEqual(res, 1)

            self.assertIsNone(lat.probe_node_latency(p_closed, timeout=0.5))

            with mock.patch.object(
                lat.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout="Reply from 127.0.0.1: bytes=32 time=14ms TTL=128\n", stderr=""),
            ):
                wg_ms = lat.probe_node_latency(p_wg, timeout=1.0)
                self.assertEqual(wg_ms, 14)

            batch = lat.probe_nodes_latency([p_open, p_closed], max_workers=4, timeout=0.8)
            self.assertIsInstance(batch["n-open"], int)
            self.assertIsNone(batch["n-closed"])
            self.assertEqual(lat.probe_nodes_latency([]), {})
        finally:
            stop_ev.set()
            srv.close()
            th.join(timeout=1.0)


if __name__ == "__main__":
    unittest.main()
