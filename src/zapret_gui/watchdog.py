from __future__ import annotations

import ipaddress
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

from . import backend as bk
from . import metrics as mt
from . import tg_lan

_WLAN_CONNECTED_RE = re.compile(r"(?im)^\s*(?:State|Состояние)\s*:\s*(?:connected|подключено)\s*$")
_WLAN_SSID_RE = re.compile(r"(?im)^\s*SSID\s*:\s*(.+?)\s*$")


def detect_active_network() -> Optional[str]:
    """Detect the currently active Wi-Fi SSID or fallback primary LAN adapter + /24 subnet."""
    try:
        netsh_exe = bk._system_exe("netsh.exe")
        proc = subprocess.run(
            [netsh_exe, "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            encoding="oem",
            errors="replace",
            timeout=3,
            creationflags=bk.CREATE_NO_WINDOW,
        )
        out = str(proc.stdout or "")
        if proc.returncode == 0 and _WLAN_CONNECTED_RE.search(out):
            m_ssid = _WLAN_SSID_RE.search(out)
            if m_ssid:
                ssid = m_ssid.group(1).strip()
                if ssid:
                    return f"Wi-Fi: {ssid}"
    except Exception:
        pass

    try:
        entries = tg_lan.get_local_lan_entries()
    except Exception:
        entries = []

    if entries:
        ip_str, label = entries[0]
        try:
            net = ipaddress.IPv4Network(f"{ip_str}/24", strict=False)
            if label:
                return f"{label} ({net})"
            return f"LAN ({net})"
        except ValueError:
            return f"{label} ({ip_str})" if label else f"LAN ({ip_str})"

    return None


def pick_next_fallback_strategy(
    history_entries: list[dict[str, Any]],
    available_strategies: list[str],
    current_strategy: str,
    min_ok_pct: int = 50,
) -> Optional[str]:
    """Pick the best alternative strategy from saved benchmark history."""
    if not history_entries or not available_strategies:
        return None
    avail_map = {str(s).strip().lower(): str(s).strip() for s in available_strategies if str(s).strip()}
    cur_low = (current_strategy or "").strip().lower()
    summary = mt.summarize_strategy_history(history_entries)
    for row in summary:
        bat = str(row.get("bat_name") or "").strip()
        bat_low = bat.lower()
        if not bat_low or bat_low == cur_low:
            continue
        if int(row.get("avg_ok_pct", 0)) < int(min_ok_pct):
            continue
        canonical = avail_map.get(bat_low)
        if canonical:
            return canonical
    return None


@dataclass
class WatchdogEvent:
    kind: str  # "zapret_down" | "tg_down" | "vpn_down" | "dpi_degraded" | "network_switched"
    title: str
    message: str
    next_strategy: str = ""
    network_name: str = ""


class WatchdogMonitor:
    """Quiet background monitor detecting unexpected service crashes and DPI degradation."""

    def __init__(self, cooldown_sec: float = 300.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.cooldown_sec = float(cooldown_sec)
        self._clock = clock
        self._expected: dict[str, Optional[bool]] = {"zapret": None, "tg": None, "vpn": None}
        self._last_seen: dict[str, bool] = {"zapret": False, "tg": False, "vpn": False}
        self._last_alert: dict[str, float] = {}
        self._suppress_until: float = 0.0
        self._svc_suppress_until: dict[str, float] = {}
        self._yt_fail_streak: int = 0

    def suppress_for(self, seconds: float) -> None:
        now = float(self._clock())
        self._suppress_until = max(self._suppress_until, now + max(0.0, float(seconds)))

    def mark_intentional_stop(self, service: str, suppress_sec: float = 15.0) -> None:
        now = float(self._clock())
        self._expected[service] = False
        self._last_seen[service] = False
        self._svc_suppress_until[service] = max(
            self._svc_suppress_until.get(service, 0.0), now + max(0.0, float(suppress_sec))
        )
        if service == "zapret":
            self._yt_fail_streak = 0

    def mark_intentional_start(self, service: str, suppress_sec: float = 15.0) -> None:
        now = float(self._clock())
        self._expected[service] = True
        self._svc_suppress_until[service] = max(
            self._svc_suppress_until.get(service, 0.0), now + max(0.0, float(suppress_sec))
        )

    def _can_alert(self, kind: str, now: float) -> bool:
        return now >= self._last_alert.get(kind, -1e9) + self.cooldown_sec

    def observe_services(
        self,
        zapret_running: bool,
        tg_running: bool,
        vpn_running: bool,
        vpn_transitioning: bool = False,
    ) -> list[WatchdogEvent]:
        now = float(self._clock())
        events: list[WatchdogEvent] = []
        meta = (
            ("zapret", bool(zapret_running), "zapret_down", "Служба Zapret остановилась", "Процесс winws2.exe неожиданно завершился."),
            ("tg", bool(tg_running), "tg_down", "TG WS Proxy остановился", "Прокси Telegram неожиданно перестал работать."),
            ("vpn", bool(vpn_running), "vpn_down", "VPN отключился", "Подключение VPN неожиданно прервалось."),
        )
        for svc, is_running, kind, title, msg in meta:
            if svc == "vpn" and vpn_transitioning:
                continue
            if is_running:
                self._last_seen[svc] = True
                if self._expected.get(svc) is not False:
                    self._expected[svc] = True
                continue
            was_running = self._last_seen.get(svc, False)
            self._last_seen[svc] = False
            if (
                was_running
                and self._expected.get(svc) is not False
                and now >= self._suppress_until
                and now >= self._svc_suppress_until.get(svc, 0.0)
                and self._can_alert(kind, now)
            ):
                self._last_alert[kind] = now
                events.append(WatchdogEvent(kind=kind, title=title, message=msg))
        return events

    def observe_pulse(
        self,
        yt_ok: bool,
        dc_ok: bool,
        cf_ok: bool,
        zapret_running: bool,
        next_strategy: Optional[str] = None,
    ) -> Optional[WatchdogEvent]:
        if not zapret_running or self._expected.get("zapret") is False:
            self._yt_fail_streak = 0
            return None
        if not cf_ok:
            # General connectivity outage, not a DPI strategy failure.
            return None
        if yt_ok:
            self._yt_fail_streak = 0
            return None

        self._yt_fail_streak += 1
        triggered = (not yt_ok and not dc_ok) or self._yt_fail_streak >= 2
        if not triggered:
            return None

        now = float(self._clock())
        if (
            now < self._suppress_until
            or now < self._svc_suppress_until.get("zapret", 0.0)
            or not self._can_alert("dpi_degraded", now)
        ):
            return None

        self._last_alert["dpi_degraded"] = now
        cand = (next_strategy or "").strip()
        if not dc_ok:
            base = "YouTube и Discord перестали отвечать (интернет работает)."
        else:
            base = "YouTube перестал отвечать при активной службе Zapret."
        if cand:
            msg = f"{base} Можно переключиться на «{cand}» из истории."
        else:
            msg = f"{base} Попробуйте перезапустить службу или выбрать другую стратегию."
        return WatchdogEvent(
            kind="dpi_degraded",
            title="Сбой обхода YouTube / Discord",
            message=msg,
            next_strategy=cand,
        )


class NetworkProfileTracker:
    """Evaluates whether Zapret should auto-switch strategies when active network changes."""

    def __init__(self) -> None:
        self.last_network: Optional[str] = None
        self._last_applied: Optional[tuple[str, str]] = None

    def reset_applied(self) -> None:
        self._last_applied = None

    def evaluate(
        self,
        current_network: Optional[str],
        network_strategies: dict[str, str],
        available_strategies: list[str],
        current_strategy: str,
        zapret_running: bool,
    ) -> Optional[tuple[str, str]]:
        if current_network:
            self.last_network = current_network
        if not current_network or not zapret_running:
            return None
        bound = network_strategies.get(current_network)
        if not bound:
            return None
        avail_map = {str(s).strip().lower(): str(s).strip() for s in available_strategies if str(s).strip()}
        target_bat = avail_map.get(str(bound).strip().lower())
        if not target_bat:
            return None
        target_low = target_bat.lower()
        if target_low == (current_strategy or "").strip().lower():
            self._last_applied = (current_network, target_low)
            return None
        if self._last_applied == (current_network, target_low):
            return None
        self._last_applied = (current_network, target_low)
        return (current_network, target_bat)
