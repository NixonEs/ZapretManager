import json
import os
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from . import backend

DIAGNOSTICS = (
    Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
    / "ZapretManager"
    / "network-diagnostics.jsonl"
)
TARGETS = (
    "wildberries.ru",
    "www.wildberries.ru",
    "www.google.com",
    "www.gstatic.com",
    "ya.ru",
    "yandex.ru",
    "www.youtube.com",
    "i.ytimg.com",
)


def record(event, **details):
    try:
        DIAGNOSTICS.parent.mkdir(parents=True, exist_ok=True)
        if DIAGNOSTICS.exists() and DIAGNOSTICS.stat().st_size >= 2_000_000:
            DIAGNOSTICS.replace(DIAGNOSTICS.with_suffix(".previous.jsonl"))
        with DIAGNOSTICS.open("a", encoding="utf-8") as output:
            output.write(
                json.dumps(
                    {"time": datetime.now().astimezone().isoformat(), "event": event, **details},
                    ensure_ascii=False,
                )
                + "\n"
            )
    except OSError:
        return False
    return True


def test_network(state, config_path):
    curl = backend._system_exe("curl.exe")

    def probe(host):
        try:
            proc = subprocess.run(
                [
                    str(curl),
                    "-sS",
                    "--noproxy",
                    "*",
                    "--connect-timeout",
                    "4",
                    "--max-time",
                    "8",
                    "-o",
                    "NUL",
                    "-w",
                    "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_total}",
                    f"https://{host}/",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            parts = proc.stdout.split()
            return {
                "host": host,
                "curl_code": proc.returncode,
                "http": parts[0] if parts else "",
                "times_dns_tcp_tls_total": parts[1:5],
            }
        except OSError as exc:
            return {"host": host, "error_type": type(exc).__name__}
        except subprocess.TimeoutExpired:
            return {"host": host, "error_type": "timeout"}

    tun = {}
    if state.get("vpn_running") and state.get("protocol") not in ("awg", "openvpn"):
        try:
            cfg = json.loads(Path(config_path).read_text("utf-8"))
            tun = {
                "default_route": cfg["route"]["final"],
                "mtu": cfg["inbounds"][0].get("mtu"),
                "dns": cfg["dns"].get("final", "local"),
            }
        except (OSError, ValueError, KeyError, IndexError):
            pass
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(probe, TARGETS))
    saved = record(
        "network_test",
        os=platform.release(),
        zapret_service=backend.query_service_state("zapret"),
        settings=state,
        tunnel=tun,
        sites=results,
    )
    return sum(result.get("curl_code") == 0 for result in results), len(results), saved
