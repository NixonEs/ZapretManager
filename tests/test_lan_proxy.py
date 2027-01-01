from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from zapret_gui import config as cfg_mod
from zapret_gui import lan_proxy as lp
from zapret_gui import ui_main as ui_mod
from zapret_gui import vpn_page as vp_mod

_QAPP = QApplication.instance() or QApplication([])
ZDIR = str(ROOT / "vendor" / "zapret-2.0.0")


class _EchoServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = int(self.sock.getsockname()[1])
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    data = conn.recv(4096)
                    if data:
                        conn.sendall(b"ECHO:" + data)
                except OSError:
                    pass

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


class _SimpleHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = f"OK:{self.path}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _raw_http_request(port: int, payload: bytes, recv_until_eof: bool = True) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if not recv_until_eof:
                break
        return b"".join(chunks)


class TestLanProxyConfigAndPac(unittest.TestCase):
    def test_appconfig_roundtrip_and_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "app_config.json"
            raw = {
                "zapret_dir": ZDIR,
                "lan_proxy_enabled": True,
                "lan_proxy_port": 99999,
                "lan_proxy_mode": "invalid_mode",
            }
            cfg_file.write_text(json.dumps(raw), encoding="utf-8")
            with mock.patch.object(cfg_mod, "detect_tg_proxy_exe", return_value=""):
                loaded = cfg_mod.load_config(cfg_file)
            self.assertTrue(loaded.lan_proxy_enabled)
            self.assertEqual(loaded.lan_proxy_port, 65535)
            self.assertEqual(loaded.lan_proxy_mode, "zapret_lists")

            loaded.lan_proxy_port = 8899
            loaded.lan_proxy_mode = "all"
            cfg_mod.save_config(loaded, cfg_file)
            reloaded = cfg_mod.load_config(cfg_file)
            self.assertEqual(reloaded.lan_proxy_port, 8899)
            self.assertEqual(reloaded.lan_proxy_mode, "all")

    def test_collect_pac_domains_and_build_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zdir = Path(tmp)
            lists = zdir / "lists"
            lists.mkdir()
            (lists / "list-general.txt").write_text(
                "# comment\n^example-blocked.org\ndomain.example.abc\nexclude-me.org\n",
                encoding="utf-8",
            )
            (lists / "list-general-user.txt").write_text("custom-video.net\n", encoding="utf-8")
            (lists / "list-exclude.txt").write_text("exclude-me.org\n", encoding="utf-8")
            (lists / "list-exclude-user.txt").write_text("bank.example.com\n", encoding="utf-8")

            p_doms, e_doms = lp.collect_pac_domains(str(zdir))
            self.assertIn("youtube.com", p_doms)
            self.assertIn("example-blocked.org", p_doms)
            self.assertIn("custom-video.net", p_doms)
            self.assertNotIn("domain.example.abc", p_doms)
            self.assertNotIn("exclude-me.org", p_doms)
            self.assertIn("exclude-me.org", e_doms)
            self.assertIn("bank.example.com", e_doms)

            pac_lists = lp.build_pac_script("192.168.31.204", 8888, "zapret_lists", p_doms, e_doms)
            self.assertIn("PROXY 192.168.31.204:8888; DIRECT", pac_lists)
            self.assertIn('"youtube.com":1', pac_lists)
            self.assertIn('"custom-video.net":1', pac_lists)
            self.assertIn("hasSuffix(h, PROXIED)", pac_lists)
            self.assertIn("*.ru", pac_lists)

            pac_all = lp.build_pac_script("192.168.31.204", 8888, "all", p_doms, e_doms)
            self.assertIn("return PROXY;", pac_all)
            self.assertNotIn("hasSuffix(h, PROXIED)", pac_all)


class TestLanProxyServerAndFirewall(unittest.TestCase):
    def test_pac_endpoint_connect_tunnel_ssrf_and_http_forward(self) -> None:
        echo = _EchoServer()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SimpleHandler)
        http_port = int(httpd.server_address[1])
        http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        http_thread.start()

        srv_safe = lp.LanHttpProxyServer(
            bind_host="127.0.0.1", port=0, mode="zapret_lists", allow_private_targets=True
        )
        srv_strict = lp.LanHttpProxyServer(
            bind_host="127.0.0.1", port=0, mode="zapret_lists", allow_private_targets=False
        )
        try:
            ok1, msg1 = srv_safe.start()
            self.assertTrue(ok1, msg1)
            safe_port = srv_safe.get_stats().port
            self.assertGreater(safe_port, 0)

            # 1a. Mobile helper page at GET /
            with mock.patch("zapret_gui.tg_proxy.load_tg_config", return_value={}):
                helper_resp = _raw_http_request(
                    safe_port,
                    b"GET / HTTP/1.1\r\nHost: 192.168.31.204:8888\r\nConnection: close\r\n\r\n",
                )
            helper_text = helper_resp.decode("utf-8")
            self.assertIn("200 OK", helper_text)
            self.assertIn("text/html; charset=utf-8", helper_text)
            self.assertIn(f"http://192.168.31.204:{safe_port}/proxy.pac", helper_text)
            self.assertIn("execCommand", helper_text)
            self.assertIn("Скопировать PAC URL", helper_text)

            # 1b. build_helper_html includes TG Proxy links when listening on LAN
            html_with_tg = lp.build_helper_html(
                "192.168.31.204",
                8888,
                mode="zapret_lists",
                domain_count=42,
                tg_cfg={
                    "host": "0.0.0.0",
                    "port": 1080,
                    "secret": "0123456789abcdef0123456789abcdef",
                },
            )
            self.assertIn(
                "tg://proxy?server=192.168.31.204&amp;port=1080&amp;secret=dd0123456789abcdef0123456789abcdef",
                html_with_tg,
            )
            self.assertIn("https://t.me/proxy?server=192.168.31.204", html_with_tg)

            # 1c. PAC endpoint honors Host IP
            pac_resp = _raw_http_request(
                safe_port,
                b"GET /proxy.pac HTTP/1.1\r\nHost: 192.168.31.204:8888\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"200 OK", pac_resp)
            self.assertIn(b"application/x-ns-proxy-autoconfig", pac_resp)
            self.assertIn(f"PROXY 192.168.31.204:{safe_port}; DIRECT".encode("utf-8"), pac_resp)

            # 2. CONNECT tunnel works bidirectionally and records stats
            with socket.create_connection(("127.0.0.1", safe_port), timeout=3.0) as s:
                s.sendall(
                    f"CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{echo.port}\r\n\r\n".encode(
                        "ascii"
                    )
                )
                head = s.recv(4096)
                self.assertIn(b"200 Connection Established", head)
                s.sendall(b"hello-zapret")
                echoed = s.recv(4096)
                self.assertEqual(echoed, b"ECHO:hello-zapret")

            # 3. Plain HTTP forwarding
            http_resp = _raw_http_request(
                safe_port,
                f"GET http://127.0.0.1:{http_port}/ping HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                ),
            )
            self.assertIn(b"200 OK", http_resp)
            self.assertIn(b"OK:/ping", http_resp)

            stats = srv_safe.get_stats()
            self.assertGreaterEqual(stats.pac_requests, 1)
            self.assertGreaterEqual(stats.total_connections, 2)
            self.assertGreater(stats.bytes_up, 0)
            self.assertGreater(stats.bytes_down, 0)

            # 4. SSRF protection blocks loopback target when allow_private_targets=False
            srv_strict.port = 0
            # Direct start with allow_private_targets=False requires port >= 1024
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                strict_port = int(probe.getsockname()[1])
            ok2, msg2 = srv_strict.start(port=strict_port)
            self.assertTrue(ok2, msg2)
            blocked = _raw_http_request(
                strict_port,
                f"CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{echo.port}\r\n\r\n".encode(
                    "ascii"
                ),
            )
            self.assertIn(b"403 Forbidden", blocked)
        finally:
            srv_safe.stop()
            srv_strict.stop()
            self.assertFalse(srv_safe.is_running())
            self.assertIsNone(srv_safe._thread)
            self.assertFalse(srv_strict.is_running())
            echo.close()
            httpd.shutdown()
            httpd.server_close()

    def test_firewall_helpers_en_and_ru(self) -> None:
        ok_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="Ok.", stderr="")
        with mock.patch.object(lp.tg_lan.subprocess, "run", return_value=ok_proc) as m_run:
            ok, msg = lp.ensure_lan_proxy_firewall_rule(8888)
        self.assertTrue(ok)
        self.assertIn("8888", msg)
        add_args = m_run.call_args_list[1].args[0]
        self.assertIn("localport=8888", add_args)
        self.assertIn("remoteip=localsubnet", add_args)

        missing = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="No rules match the specified criteria.", stderr=""
        )
        with mock.patch.object(lp.tg_lan.subprocess, "run", return_value=missing):
            ok_rm, _ = lp.remove_lan_proxy_firewall_rule()
        self.assertTrue(ok_rm)

        ru_show = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=(
                "Имя правила:                          ZapretManager Wi-Fi Proxy LAN\n"
                "Включен:                              Да\n"
                "Действие:                             Разрешить\n"
                "Локальный порт:                       8888\n"
            ).encode("utf-8"),
            stderr=b"",
        )
        with mock.patch.object(lp.tg_lan.subprocess, "run", return_value=ru_show):
            ok_present, _ = lp.is_lan_proxy_firewall_rule_present(8888)
        self.assertTrue(ok_present)


class TestLanProxyDialogAndMainWindow(unittest.TestCase):
    def test_lan_proxy_dialog_offscreen(self) -> None:
        srv = lp.LanHttpProxyServer(bind_host="127.0.0.1", port=8888)
        state = {"running": False}
        entries = [("192.168.31.248", "Ethernet"), ("192.168.31.204", "Wi-Fi (Беспроводная сеть 2)")]

        def _fake_status(port: int, mode: str) -> dict[str, object]:
            return {
                "stats": lp.LanProxyStats(
                    running=state["running"],
                    port=port,
                    mode=mode,
                    domain_count=42,
                    recent_clients=["192.168.31.12"],
                ),
                "firewall_ok": state["running"],
                "zapret_running": True,
            }

        def _fake_start(port: int, mode: str) -> tuple[bool, str]:
            state["running"] = True
            return True, f"Started :{port} ({mode})"

        def _fake_stop() -> tuple[bool, str]:
            state["running"] = False
            return True, "Stopped"

        with (
            mock.patch.object(lp.tg_lan, "get_local_lan_ips", return_value=[ip for ip, _ in entries]),
            mock.patch.object(lp.tg_lan, "get_local_lan_entries", return_value=entries),
        ):
            dlg = lp.LanProxyDialog(
                srv,
                port=8888,
                mode="zapret_lists",
                on_start=_fake_start,
                on_stop=_fake_stop,
                check_status=_fake_status,
                is_admin=True,
            )
            self.assertEqual(dlg.ip_combo.itemText(0), "192.168.31.248  ·  Ethernet")
            self.assertEqual(dlg._current_helper_url, "http://192.168.31.248:8888/")
            self.assertEqual(dlg.pac_url_edit.text(), "http://192.168.31.248:8888/proxy.pac")
            self.assertTrue(hasattr(dlg, "lbl_qr_hint"))
            self.assertFalse(dlg.qr_label.pixmap().isNull())

            dlg.ip_combo.setCurrentIndex(1)
            dlg.edit_port.setText("9090")
            self.assertEqual(dlg._current_helper_url, "http://192.168.31.204:9090/")
            self.assertEqual(dlg.pac_url_edit.text(), "http://192.168.31.204:9090/proxy.pac")

            cb = QGuiApplication.clipboard()
            dlg.btn_copy_host.click()
            self.assertEqual(cb.text(), "192.168.31.204")
            dlg.btn_copy_port.click()
            self.assertEqual(cb.text(), "9090")
            dlg.btn_copy_pac_small.click()
            self.assertEqual(cb.text(), "http://192.168.31.204:9090/proxy.pac")

            self.assertFalse(dlg.btn_start_proxy.isHidden())
            dlg.btn_start_proxy.click()
            self.assertTrue(dlg.btn_start_proxy.isHidden())
            self.assertFalse(dlg.btn_stop_proxy.isHidden())

            dlg.btn_stop_proxy.click()
            self.assertFalse(dlg.btn_start_proxy.isHidden())
            self.assertTrue(hasattr(dlg, "_stats_timer"))
            self.assertTrue(dlg._stats_timer.isActive())
            dlg.close()
            self.assertFalse(dlg._stats_timer.isActive())

    def test_mainwindow_lan_proxy_controls_and_tray(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            zdir = tdir / "zapret"
            (zdir / "lists").mkdir(parents=True)
            (zdir / "bin").mkdir(parents=True)
            (zdir / "service.bat").write_text("", encoding="utf-8")
            (zdir / "bin" / "winws2.exe").write_bytes(b"MZ")
            vpn_tmp = tdir / "vpn"
            vpn_tmp.mkdir(parents=True)

            fake_cfg = cfg_mod.AppConfig(
                zapret_dir=str(zdir),
                auto_check_updates=False,
                live_metrics_enabled=False,
                lan_proxy_enabled=False,
                tg_proxy_exe="",
            )
            with (
                mock.patch.object(ui_mod, "load_config", return_value=fake_cfg),
                mock.patch.object(ui_mod, "save_config", return_value=None),
                mock.patch.object(ui_mod.MainWindow, "refresh_all", return_value=None),
                mock.patch.object(vp_mod, "DATA", vpn_tmp),
                mock.patch.object(vp_mod, "STORE", vpn_tmp / "profiles.json"),
                mock.patch.object(vp_mod.vpn_killswitch, "disable_killswitch", return_value=(True, "ok")),
            ):
                win = ui_mod.MainWindow()
                try:
                    self.assertTrue(hasattr(win, "sw_lan_proxy"))
                    self.assertTrue(hasattr(win, "pill_lan_proxy"))
                    self.assertTrue(hasattr(win, "btn_lan_proxy_setup"))
                    self.assertTrue(hasattr(win, "act_tray_lan_proxy"))
                    self.assertFalse(win._lan_proxy.is_running())
                finally:
                    win._timer.stop()
                    win._pulse_timer.stop()
                    win._lan_proxy.stop()
                    if getattr(win, "tray", None) is not None:
                        win.tray.hide()
                    win._force_quit = True
                    win.close()
                    win.deleteLater()
                    _QAPP.processEvents()


if __name__ == "__main__":
    unittest.main()
