from __future__ import annotations

import os
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from zapret_gui import qr_code, tg_lan

_QAPP = QApplication.instance() or QApplication([])


def _expected_finder() -> list[list[bool]]:
    return [
        [
            (r in (0, 6) or c in (0, 6)) or (2 <= r <= 4 and 2 <= c <= 4)
            for c in range(7)
        ]
        for r in range(7)
    ]


def _gf_eval(poly: list[int], x: int) -> int:
    acc = 0
    for coef in poly:
        acc = qr_code._gf_mul(acc, x) ^ coef
    return acc


def _decode_qr_roundtrip(mat: list[list[bool]]) -> tuple[int, str, int, str]:
    """Extract format info, version info, verify RS syndromes, and decode UTF-8 byte payload."""
    n = len(mat)
    version = (n - 17) // 4
    assert 17 + 4 * version == n

    # Read both copies of format info (MSB=bit 14 .. LSB=bit 0)
    fmt_a_bits = (
        [mat[8][i] for i in range(6)]
        + [mat[8][7], mat[8][8], mat[7][8]]
        + [mat[5 - i][8] for i in range(6)]
    )
    fmt_b_bits = (
        [mat[n - 1 - i][8] for i in range(7)]
        + [mat[8][n - 8 + i] for i in range(8)]
    )
    assert fmt_a_bits == fmt_b_bits, "Format info copies do not match"

    fmt_raw = 0
    for b in fmt_a_bits:
        fmt_raw = (fmt_raw << 1) | int(b)
    fmt_unmasked = fmt_raw ^ qr_code._FORMAT_MASK
    ecc_bits = (fmt_unmasked >> 13) & 0b11
    mask_id = (fmt_unmasked >> 10) & 0b111
    ecc = {0b01: "L", 0b00: "M"}[ecc_bits]
    assert qr_code._format_bits(ecc, mask_id) == fmt_raw

    # Check version info blocks for V >= 7
    if version >= 7:
        expected_ver = qr_code._version_bits(version)
        for i in range(18):
            expected_bit = bool((expected_ver >> i) & 1)
            a = n - 11 + (i % 3)
            b = i // 3
            assert mat[a][b] is expected_bit
            assert mat[b][a] is expected_bit

    # Read zig-zag data + remainder bits using function mask
    _, is_func = qr_code._build_base_matrix(version)
    bits: list[int] = []
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if upward else range(n)
        for row in rows:
            for c in (col, col - 1):
                if not is_func[row][c]:
                    val = mat[row][c]
                    if qr_code._mask_condition(mask_id, row, c):
                        val = not val
                    bits.append(int(val))
        upward = not upward
        col -= 2

    ec_len, g1_b, g1_d, g2_b, g2_d = qr_code._EC_BLOCKS[ecc][version]
    total_cw = (g1_b * g1_d + g2_b * g2_d) + ec_len * (g1_b + g2_b)
    assert len(bits) == total_cw * 8 + qr_code._REMAINDER_BITS[version]

    stream_cw = [
        int("".join(str(b) for b in bits[i : i + 8]), 2)
        for i in range(0, total_cw * 8, 8)
    ]

    # De-interleave data and EC blocks
    block_data_lens = [g1_d] * g1_b + [g2_d] * g2_b
    data_blocks = [[] for _ in block_data_lens]
    pos = 0
    max_data_len = max(block_data_lens)
    for i in range(max_data_len):
        for bi, blen in enumerate(block_data_lens):
            if i < blen:
                data_blocks[bi].append(stream_cw[pos])
                pos += 1
    ec_blocks = [[] for _ in block_data_lens]
    for _ in range(ec_len):
        for bi in range(len(block_data_lens)):
            ec_blocks[bi].append(stream_cw[pos])
            pos += 1
    assert pos == total_cw

    # Verify every Reed-Solomon block has zero syndrome at alpha^0 .. alpha^(ec_len-1)
    for dblk, eblk in zip(data_blocks, ec_blocks):
        full = dblk + eblk
        for i in range(ec_len):
            assert _gf_eval(full, qr_code._GF_EXP[i]) == 0

    all_data_cw = [cw for blk in data_blocks for cw in blk]
    data_bits = "".join(f"{cw:08b}" for cw in all_data_cw)
    mode = data_bits[:4]
    assert mode == "0100"
    count_bits = 8 if version <= 9 else 16
    length = int(data_bits[4 : 4 + count_bits], 2)
    payload_start = 4 + count_bits
    payload_bytes = bytes(
        int(data_bits[payload_start + i * 8 : payload_start + (i + 1) * 8], 2)
        for i in range(length)
    )
    return version, ecc, mask_id, payload_bytes.decode("utf-8")


class TestQrCodeEncoder(unittest.TestCase):
    def test_matrix_structure_function_patterns_and_roundtrip(self) -> None:
        cases = [
            ("hi", 1),
            (
                "tg://proxy?server=192.168.1.100&port=1443&secret=dd0123456789abcdef0123456789abcdef",
                5,
            ),
            ("https://example.com/" + "a" * 120, 8),
            ("Привет, Wi-Fi! " + "z" * 100, 7),
        ]
        finder = _expected_finder()
        for payload, expected_version in cases:
            with self.subTest(payload_len=len(payload)):
                mat = qr_code.encode_qr_matrix(payload, ecc="M")
                n = len(mat)
                self.assertEqual(n, 17 + 4 * expected_version)
                self.assertTrue(all(len(row) == n for row in mat))

                for top, left in ((0, 0), (0, n - 7), (n - 7, 0)):
                    extracted = [mat[top + r][left : left + 7] for r in range(7)]
                    self.assertEqual(extracted, finder)

                for i in range(8, n - 8):
                    expected = (i % 2) == 0
                    self.assertIs(mat[6][i], expected)
                    self.assertIs(mat[i][6], expected)

                self.assertIs(mat[4 * expected_version + 9][8], True)
                self.assertEqual(qr_code.encode_qr_matrix(payload, ecc="M"), mat)

                ver, ecc, _, decoded = _decode_qr_roundtrip(mat)
                self.assertEqual(ver, expected_version)
                self.assertEqual(ecc, "M")
                self.assertEqual(decoded, payload)

    def test_codeword_table_matches_geometry_all_versions(self) -> None:
        for ecc in ("L", "M"):
            for version in range(1, 11):
                _, is_func = qr_code._build_base_matrix(version)
                free_modules = sum(1 for row in is_func for occupied in row if not occupied)
                ec_len, g1_b, g1_d, g2_b, g2_d = qr_code._EC_BLOCKS[ecc][version]
                total_cw = (g1_b * g1_d + g2_b * g2_d) + ec_len * (g1_b + g2_b)
                expected_bits = total_cw * 8 + qr_code._REMAINDER_BITS[version]
                self.assertEqual(free_modules, expected_bits, f"Mismatch at V{version}-{ecc}")

    def test_format_and_version_reference_vectors(self) -> None:
        self.assertEqual(qr_code._format_bits("L", 0), 0x77C4)
        self.assertEqual(qr_code._format_bits("M", 0), 0x5412)
        self.assertEqual(qr_code._version_bits(7), 0x07C94)

    def test_ecc_l_supports_longer_payload_and_roundtrips(self) -> None:
        text = "x" * 250
        with self.assertRaises(ValueError):
            qr_code.encode_qr_matrix(text, ecc="M")
        mat = qr_code.encode_qr_matrix(text, ecc="L")
        self.assertEqual(len(mat), 17 + 4 * 10)
        ver, ecc, _, decoded = _decode_qr_roundtrip(mat)
        self.assertEqual(ver, 10)
        self.assertEqual(ecc, "L")
        self.assertEqual(decoded, text)

    def test_empty_and_too_long_and_bad_ecc_raise(self) -> None:
        with self.assertRaises(ValueError):
            qr_code.encode_qr_matrix("")
        with self.assertRaises(ValueError):
            qr_code.encode_qr_matrix("a" * 300, ecc="L")
        with self.assertRaises(ValueError):
            qr_code.encode_qr_matrix("hello", ecc="Z")

    def test_render_qr_pixmap_offscreen(self) -> None:
        self.assertIsNotNone(_QAPP)
        pix = qr_code.render_qr_pixmap(
            "tg://proxy?server=192.168.1.42&port=1443&secret=dd0123456789abcdef0123456789abcdef",
            size=240,
            border=4,
            ecc="M",
        )
        self.assertFalse(pix.isNull())
        self.assertEqual(pix.width(), 240)
        self.assertEqual(pix.height(), 240)

        img = pix.toImage()
        self.assertEqual(img.pixelColor(0, 0).rgb(), 0xFFFFFFFF)
        has_black = any(
            img.pixelColor(x, y).rgb() == 0xFF000000
            for y in range(20, 220, 2)
            for x in range(20, 220, 2)
        )
        self.assertTrue(has_black)

    def test_qr_code_dialog_instantiates(self) -> None:
        dlg = qr_code.QrCodeDialog(
            "tg://proxy?server=192.168.1.42&port=1443&secret=dd0123456789abcdef0123456789abcdef",
            title="Test QR",
            subtitle="Scan me",
        )
        self.assertTrue(dlg.uri_edit.isReadOnly())
        self.assertIsNotNone(dlg.qr_label.pixmap())
        self.assertFalse(dlg.qr_label.pixmap().isNull())
        dlg.close()


class TestTgLanHelpers(unittest.TestCase):
    def test_get_local_lan_ips_filters_and_prioritizes(self) -> None:
        fake_addrs = {
            "Loopback": [SimpleNamespace(family=socket.AF_INET, address="127.0.0.1")],
            "LinkLocal": [SimpleNamespace(family=socket.AF_INET, address="169.254.12.34")],
            "TUN": [SimpleNamespace(family=socket.AF_INET, address="172.29.252.2")],
            "Public": [SimpleNamespace(family=socket.AF_INET, address="8.8.4.4")],
            "DownWifi": [SimpleNamespace(family=socket.AF_INET, address="192.168.99.9")],
            "Ethernet": [
                SimpleNamespace(family=socket.AF_INET, address="192.168.56.1"),
                SimpleNamespace(family=socket.AF_INET6, address="fe80::1"),
            ],
            "Wi-Fi": [SimpleNamespace(family=socket.AF_INET, address="192.168.1.50")],
        }
        fake_stats = {k: SimpleNamespace(isup=(k != "DownWifi")) for k in fake_addrs}
        with (
            patch.object(tg_lan.psutil, "net_if_addrs", return_value=fake_addrs),
            patch.object(tg_lan.psutil, "net_if_stats", return_value=fake_stats),
            patch.object(tg_lan, "_detect_primary_outbound_ip", return_value="192.168.1.50"),
        ):
            ips = tg_lan.get_local_lan_ips()
        self.assertEqual(ips, ["192.168.1.50", "192.168.56.1"])

    def test_build_lan_tg_proxy_url(self) -> None:
        cfg = {"port": 1443, "secret": "0123456789abcdef0123456789abcdef"}
        url, ip = tg_lan.build_lan_tg_proxy_url(cfg, lan_ip="192.168.1.77")
        self.assertEqual(ip, "192.168.1.77")
        self.assertEqual(
            url,
            "tg://proxy?server=192.168.1.77&port=1443&secret=dd0123456789abcdef0123456789abcdef",
        )

        url_https, ip_https = tg_lan.build_lan_tg_proxy_url(cfg, lan_ip="192.168.1.77", scheme="https")
        self.assertEqual(ip_https, "192.168.1.77")
        self.assertEqual(
            url_https,
            "https://t.me/proxy?server=192.168.1.77&port=1443&secret=dd0123456789abcdef0123456789abcdef",
        )

        with patch.object(tg_lan, "get_local_lan_ips", return_value=[]):
            url_fb, ip_fb = tg_lan.build_lan_tg_proxy_url(cfg)
        self.assertEqual(ip_fb, "127.0.0.1")
        self.assertIn("server=127.0.0.1", url_fb)

        for bad_port in (0, 70000, "1443", True):
            with self.assertRaises(ValueError):
                tg_lan.build_lan_tg_proxy_url({"port": bad_port, "secret": "abc"})

    def test_ensure_firewall_rejects_invalid_port(self) -> None:
        for bad_port in (0, -1, 65536, 70000, "1443", None, True):
            with self.subTest(bad_port=bad_port):
                with patch.object(tg_lan.subprocess, "run") as mock_run:
                    ok, msg = tg_lan.ensure_tg_firewall_rule(bad_port)
                self.assertFalse(ok)
                self.assertTrue(msg)
                mock_run.assert_not_called()

    def test_ensure_firewall_rule_netsh_args(self) -> None:
        ok_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="Ok.", stderr="")
        with patch.object(tg_lan.subprocess, "run", return_value=ok_proc) as mock_run:
            ok, msg = tg_lan.ensure_tg_firewall_rule(1443)
        self.assertTrue(ok)
        self.assertIn("1443", msg)
        self.assertEqual(mock_run.call_count, 2)
        add_call = mock_run.call_args_list[1]
        args = add_call.args[0]
        self.assertTrue(args[0].lower().endswith("netsh.exe"))
        self.assertEqual(
            args[1:],
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={tg_lan.FIREWALL_RULE_NAME}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                "localport=1443",
                "remoteip=localsubnet",
                "profile=private,public",
            ],
        )
        self.assertEqual(add_call.kwargs.get("creationflags"), tg_lan.bk.CREATE_NO_WINDOW)

    def test_remove_firewall_rule_handles_missing(self) -> None:
        missing = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="No rules match the specified criteria.", stderr=""
        )
        with patch.object(tg_lan.subprocess, "run", return_value=missing) as mock_run:
            ok, _ = tg_lan.remove_tg_firewall_rule()
        self.assertTrue(ok)
        args = mock_run.call_args.args[0]
        self.assertTrue(args[0].lower().endswith("netsh.exe"))
        self.assertEqual(
            args[1:],
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={tg_lan.FIREWALL_RULE_NAME}",
            ],
        )

    def test_detect_tg_proxy_engine(self) -> None:
        cases = [
            ("", "Не найден"),
            (r"C:\apps\tg-ws-proxy-rs.exe", "tg-ws-proxy-rs"),
            (r"C:\apps\tg_ws_proxy_rs_x64.exe", "tg-ws-proxy-rs"),
            (r"C:\apps\TgWsProxy_windows.exe", "TgWsProxy (Flowseal)"),
            (r"C:\apps\custom-proxy.exe", "Неизвестный прокси"),
        ]
        for exe_path, expected in cases:
            with self.subTest(exe_path=exe_path):
                self.assertEqual(tg_lan.detect_tg_proxy_engine(exe_path), expected)

    def test_tg_lan_qr_dialog_offscreen(self) -> None:
        cfg = {
            "host": "127.0.0.1",
            "port": 1443,
            "secret": "0123456789abcdef0123456789abcdef",
        }
        called_ports: list[int] = []
        with patch.object(tg_lan, "get_local_lan_ips", return_value=["192.168.1.10", "10.0.0.5"]):
            dlg = tg_lan.TgLanQrDialog(
                cfg,
                exe_path=r"C:\missing\tg-ws-proxy-rs.exe",
                on_open_firewall=lambda p: (called_ports.append(p) or True, f"Opened {p}"),
                is_admin=True,
            )
            self.assertIn("tg-ws-proxy-rs", dlg.lbl_engine.text())
            self.assertIn("192.168.1.10", dlg.uri_edit.text())
            self.assertFalse(dlg.qr_label.pixmap().isNull())

            dlg.ip_combo.setCurrentText("10.0.0.5")
            self.assertIn("10.0.0.5", dlg.uri_edit.text())

            dlg.btn_firewall.click()
            self.assertEqual(called_ports, [1443])
            self.assertIn("Opened 1443", dlg.lbl_fw_status.text())
            dlg.close()

    def test_get_local_lan_ips_excludes_virtual_adapters_when_physical_present(self) -> None:
        fake_addrs = {
            "vEthernet (WSL (Hyper-V firewall))": [SimpleNamespace(family=socket.AF_INET, address="192.168.64.1")],
            "vgate0": [SimpleNamespace(family=socket.AF_INET, address="172.30.231.248")],
            "Ethernet": [SimpleNamespace(family=socket.AF_INET, address="192.168.31.248")],
            "Беспроводная сеть 2": [SimpleNamespace(family=socket.AF_INET, address="192.168.31.204")],
        }
        fake_stats = {k: SimpleNamespace(isup=True) for k in fake_addrs}
        with (
            patch.object(tg_lan.psutil, "net_if_addrs", return_value=fake_addrs),
            patch.object(tg_lan.psutil, "net_if_stats", return_value=fake_stats),
            patch.object(tg_lan, "_detect_primary_outbound_ip", return_value="192.168.31.248"),
        ):
            ips = tg_lan.get_local_lan_ips()
        self.assertEqual(ips, ["192.168.31.248", "192.168.31.204"])

    def test_enable_lan_mode_restarts_running_proxy_and_passive_listen_check(self) -> None:
        import tempfile
        from pathlib import Path
        from zapret_gui import tg_proxy as tg

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cfg_path = tdir / "config.json"
            exe_path = tdir / "TgWsProxy_windows.exe"
            exe_path.write_bytes(b"MZ")
            cfg = {"port": 1080, "secret": "0123456789abcdef0123456789abcdef"}
            with (
                patch.object(tg_lan, "ensure_tg_firewall_rule", return_value=(True, "FW OK")),
                patch.object(tg, "get_tg_pids", return_value=[(1234, str(exe_path))]),
                patch.object(tg, "restart_tg_proxy", return_value=(True, "Restarted")) as m_rest,
            ):
                ok, msg = tg.enable_lan_mode(
                    cfg,
                    config_path=cfg_path,
                    exe_path=str(exe_path),
                    restart_if_running=True,
                )
            self.assertTrue(ok, msg)
            self.assertIn("0.0.0.0:1080", msg)
            self.assertIn("Restarted", msg)
            m_rest.assert_called_once_with(str(exe_path))

        fake_conn = SimpleNamespace(
            status=tg.psutil.CONN_LISTEN,
            laddr=SimpleNamespace(ip="127.0.0.1", port=1080),
        )
        fake_proc = SimpleNamespace(net_connections=lambda kind="tcp": [fake_conn])
        with patch.object(tg.psutil, "Process", return_value=fake_proc):
            bound = tg.get_tg_listening_addresses([1234], 1080)
        self.assertEqual(bound, ["127.0.0.1"])

    def test_get_local_lan_entries_labels_and_filtering(self) -> None:
        fake_addrs = {
            "vEthernet (WSL (Hyper-V firewall))": [SimpleNamespace(family=socket.AF_INET, address="192.168.64.1")],
            "vgate0": [SimpleNamespace(family=socket.AF_INET, address="172.30.231.248")],
            "Ethernet": [SimpleNamespace(family=socket.AF_INET, address="192.168.31.248")],
            "Беспроводная сеть 2": [SimpleNamespace(family=socket.AF_INET, address="192.168.31.204")],
        }
        fake_stats = {k: SimpleNamespace(isup=True) for k in fake_addrs}
        with (
            patch.object(tg_lan.psutil, "net_if_addrs", return_value=fake_addrs),
            patch.object(tg_lan.psutil, "net_if_stats", return_value=fake_stats),
            patch.object(tg_lan, "_detect_primary_outbound_ip", return_value="192.168.31.248"),
        ):
            entries = tg_lan.get_local_lan_entries()
        self.assertEqual(
            entries,
            [
                ("192.168.31.248", "Ethernet"),
                ("192.168.31.204", "Wi-Fi (Беспроводная сеть 2)"),
            ],
        )

    def test_is_tg_firewall_rule_present_en_and_ru(self) -> None:
        en_ok = (
            "Rule Name:                            ZapretManager TG Proxy LAN\n"
            "Enabled:                              Yes\n"
            "Action:                               Allow\n"
            "LocalPort:                            1443\n"
        )
        ru_ok = (
            "Имя правила:                          ZapretManager TG Proxy LAN\n"
            "Включено:                             Да\n"
            "Действие:                             Разрешить\n"
            "Локальный порт:                       1080, 1443\n"
        )
        wrong_port = (
            "Rule Name:                            ZapretManager TG Proxy LAN\n"
            "Enabled:                              Yes\n"
            "Action:                               Allow\n"
            "LocalPort:                            1080\n"
        )
        disabled_rule = (
            "Rule Name:                            ZapretManager TG Proxy LAN\n"
            "Enabled:                              No\n"
            "Action:                               Allow\n"
            "LocalPort:                            1443\n"
        )
        ru_real = (
            "Имя правила:                          ZapretManager TG Proxy LAN\n"
            "Включен:                              Да\n"
            "Действие:                             Разрешить\n"
            "Локальный порт:                       1443\n"
        )
        cases = [
            (0, en_ok, "", True),
            (0, ru_ok, "", True),
            (0, ru_real.encode("utf-8"), b"", True),
            (0, ru_real.encode("cp866"), b"", True),
            (0, wrong_port, "", False),
            (0, disabled_rule, "", False),
            (1, "No rules match the specified criteria.", "", False),
        ]
        for rc, out, err, expected in cases:
            with self.subTest(expected=expected, out_type=type(out).__name__, out_head=out[:25]):
                proc = subprocess.CompletedProcess(args=[], returncode=rc, stdout=out, stderr=err)
                with patch.object(tg_lan.subprocess, "run", return_value=proc):
                    ok, _ = tg_lan.is_tg_firewall_rule_present(1443)
                self.assertIs(ok, expected)

    def test_inspect_tg_lan_readiness_states(self) -> None:
        from zapret_gui import tg_proxy as tg

        # Stopped proxy -> TCP test must not run
        with (
            patch.object(tg, "get_tg_pids", return_value=[]),
            patch.object(tg_lan, "is_tg_firewall_rule_present", return_value=(False, "missing")),
            patch.object(tg_lan, "check_lan_tcp_reachable") as m_tcp,
        ):
            st = tg_lan.inspect_tg_lan_readiness({"host": "0.0.0.0", "port": 1443}, lan_ip="192.168.31.204")
        self.assertFalse(st.proxy_running)
        self.assertFalse(st.ready)
        m_tcp.assert_not_called()

        # Bound to 127.0.0.1 only -> TCP test must not run
        with (
            patch.object(tg, "get_tg_pids", return_value=[(100, "x.exe")]),
            patch.object(tg, "get_tg_listening_addresses", return_value=["127.0.0.1"]),
            patch.object(tg_lan, "is_tg_firewall_rule_present", return_value=(True, "ok")),
            patch.object(tg_lan, "check_lan_tcp_reachable") as m_tcp,
        ):
            st = tg_lan.inspect_tg_lan_readiness({"host": "127.0.0.1", "port": 1443}, lan_ip="192.168.31.204")
        self.assertTrue(st.proxy_running)
        self.assertFalse(st.listening_lan)
        self.assertFalse(st.ready)
        m_tcp.assert_not_called()

        # Bound to 0.0.0.0 + FW ok + TCP ok -> ready
        with (
            patch.object(tg, "get_tg_pids", return_value=[(100, "x.exe")]),
            patch.object(tg, "get_tg_listening_addresses", return_value=["0.0.0.0"]),
            patch.object(tg_lan, "is_tg_firewall_rule_present", return_value=(True, "ok")),
            patch.object(tg_lan, "check_lan_tcp_reachable", return_value=True) as m_tcp,
        ):
            st = tg_lan.inspect_tg_lan_readiness({"host": "0.0.0.0", "port": 1443}, lan_ip="192.168.31.204")
        self.assertTrue(st.ready)
        m_tcp.assert_called_once_with("192.168.31.204", 1443)

    def test_enable_lan_mode_start_if_stopped(self) -> None:
        import json
        import tempfile
        from zapret_gui import tg_proxy as tg

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cfg_path = tdir / "config.json"
            exe_path = tdir / "TgWsProxy_windows.exe"
            exe_path.write_bytes(b"MZ")
            cfg = {"host": "127.0.0.1", "port": 1443, "secret": "0123456789abcdef0123456789abcdef"}
            with (
                patch.object(tg_lan, "ensure_tg_firewall_rule", return_value=(True, "FW OK")),
                patch.object(tg, "get_tg_pids", return_value=[]),
                patch.object(tg, "start_tg_proxy", return_value=(True, "Started")) as m_start,
            ):
                ok, msg = tg.enable_lan_mode(
                    cfg,
                    config_path=cfg_path,
                    exe_path=str(exe_path),
                    restart_if_running=True,
                    start_if_stopped=True,
                )
            self.assertTrue(ok, msg)
            self.assertIn("Started", msg)
            m_start.assert_called_once_with(str(exe_path))
            saved = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["host"], "0.0.0.0")

    def test_tg_lan_qr_dialog_wizard_checks_fix_and_manual_copy(self) -> None:
        from PySide6.QtGui import QGuiApplication

        cfg = {
            "host": "127.0.0.1",
            "port": 1443,
            "secret": "0123456789abcdef0123456789abcdef",
        }
        state = {"ready": False}
        fix_calls: list[dict[str, object]] = []

        def _fake_check(c: dict[str, object], ip: str) -> tg_lan.TgLanCheckStatus:
            if state["ready"]:
                return tg_lan.TgLanCheckStatus(
                    proxy_running=True,
                    listening_lan=True,
                    cfg_host_lan=True,
                    firewall_ok=True,
                    firewall_detail="ok",
                    tcp_reachable=True,
                    bound_addresses=["0.0.0.0"],
                    port=int(c["port"]),
                    lan_ip=ip,
                )
            return tg_lan.TgLanCheckStatus(
                proxy_running=True,
                listening_lan=False,
                cfg_host_lan=False,
                firewall_ok=False,
                firewall_detail="missing",
                tcp_reachable=False,
                bound_addresses=["127.0.0.1"],
                port=int(c["port"]),
                lan_ip=ip,
            )

        def _fake_enable(c: dict[str, object]) -> tuple[bool, str, dict[str, object]]:
            fix_calls.append(dict(c))
            state["ready"] = True
            updated = dict(c)
            updated["host"] = "0.0.0.0"
            return True, "LAN enabled", updated

        entries = [
            ("192.168.31.248", "Ethernet"),
            ("192.168.31.204", "Wi-Fi (Беспроводная сеть 2)"),
        ]
        with (
            patch.object(tg_lan, "get_local_lan_ips", return_value=[ip for ip, _ in entries]),
            patch.object(tg_lan, "get_local_lan_entries", return_value=entries),
        ):
            dlg = tg_lan.TgLanQrDialog(
                cfg,
                exe_path=r"C:\missing\TgWsProxy_windows.exe",
                on_enable_lan=_fake_enable,
                check_readiness=_fake_check,
                is_admin=True,
            )
            self.assertEqual(dlg.ip_combo.itemText(0), "192.168.31.248  ·  Ethernet")
            self.assertEqual(dlg.ip_combo.itemText(1), "192.168.31.204  ·  Wi-Fi (Беспроводная сеть 2)")
            self.assertTrue(dlg.uri_edit.text().startswith("https://t.me/proxy?"))
            self.assertIn("server=192.168.31.248", dlg.uri_edit.text())
            dlg.qr_scheme_combo.setCurrentIndex(1)
            self.assertTrue(dlg.uri_edit.text().startswith("tg://proxy?"))
            dlg.qr_scheme_combo.setCurrentIndex(0)
            self.assertTrue(dlg.uri_edit.text().startswith("https://t.me/proxy?"))
            self.assertEqual(dlg.edit_manual_host.text(), "192.168.31.248")
            self.assertEqual(dlg.edit_manual_port.text(), "1443")
            self.assertEqual(dlg.edit_manual_secret.text(), "dd0123456789abcdef0123456789abcdef")

            cb = QGuiApplication.clipboard()
            dlg.btn_copy_host.click()
            self.assertEqual(cb.text(), "192.168.31.248")
            dlg.btn_copy_port.click()
            self.assertEqual(cb.text(), "1443")
            dlg.btn_copy_secret.click()
            self.assertEqual(cb.text(), "dd0123456789abcdef0123456789abcdef")

            dlg.ip_combo.setCurrentIndex(1)
            self.assertIn("server=192.168.31.204", dlg.uri_edit.text())
            self.assertEqual(dlg.edit_manual_host.text(), "192.168.31.204")

            self.assertFalse(dlg.btn_fix_lan.isHidden())
            self.assertTrue(dlg.lbl_ready_badge.isHidden())

            dlg.btn_fix_lan.click()
            self.assertEqual(len(fix_calls), 1)
            self.assertTrue(dlg.btn_fix_lan.isHidden())
            self.assertFalse(dlg.lbl_ready_badge.isHidden())
            self.assertIn("LAN enabled", dlg.lbl_fw_status.text())
            dlg.close()


if __name__ == "__main__":
    unittest.main()
