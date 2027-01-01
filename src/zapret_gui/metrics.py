from __future__ import annotations

import json
import re
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import psutil

from . import backend as bk
from .config import PROJECT_DIR, atomic_write_text

STRATEGY_HISTORY_PATH = PROJECT_DIR / "strategy_history.json"

PULSE_TARGETS: tuple[tuple[str, str, str], ...] = (
    ("youtube", "YouTube", "https://www.youtube.com"),
    ("discord", "Discord", "https://discord.com"),
    ("cloudflare", "Cloudflare", "https://www.cloudflare.com"),
)


@dataclass
class ProcessMetrics:
    running: bool = False
    pids: list[int] = field(default_factory=list)
    uptime_sec: float = 0.0
    ram_mb: float = 0.0
    cpu_pct: float = 0.0


@dataclass
class ServicePulseSample:
    key: str
    label: str
    ok: bool
    ms: int
    timestamp: float


def classify_process_group(name: str) -> Optional[str]:
    low = (name or "").strip().lower()
    if not low:
        return None
    if low in ("winws2.exe", "winws.exe"):
        return "zapret"
    if "tgwsproxy" in low or "tg-ws-proxy" in low or "tg_ws_proxy" in low:
        return "tg"
    if low == "sing-box.exe":
        return "vpn"
    return None


class ProcessMetricsCollector:
    """Non-blocking psutil process tracker caching Process objects for CPU % deltas."""

    def __init__(self) -> None:
        self._cache: dict[tuple[int, float], psutil.Process] = {}

    def collect(self) -> dict[str, ProcessMetrics]:
        now = time.time()
        seen_keys: set[tuple[int, float]] = set()
        buckets: dict[str, list[psutil.Process]] = {"zapret": [], "tg": [], "vpn": []}

        for proc in psutil.process_iter(["pid", "name", "create_time"]):
            try:
                info = proc.info
                group = classify_process_group(info.get("name") or "")
                if group is None:
                    continue
                pid = int(info["pid"])
                ctime = float(info.get("create_time") or 0.0)
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, TypeError, ValueError):
                continue

            key = (pid, ctime)
            seen_keys.add(key)
            cached = self._cache.get(key)
            if cached is None:
                cached = proc
                try:
                    cached.cpu_percent(interval=None)
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass
                self._cache[key] = cached
            buckets[group].append(cached)

        for stale in list(self._cache.keys()):
            if stale not in seen_keys:
                self._cache.pop(stale, None)

        result: dict[str, ProcessMetrics] = {}
        for group, procs in buckets.items():
            if not procs:
                result[group] = ProcessMetrics()
                continue
            pids: list[int] = []
            ram_bytes = 0
            cpu_total = 0.0
            oldest_ctime: Optional[float] = None
            for p in procs:
                try:
                    pid_val = int(p.pid)
                    rss = int(p.memory_info().rss)
                    cpu = float(p.cpu_percent(interval=None))
                    pctime = float(p.create_time())
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue
                pids.append(pid_val)
                ram_bytes += rss
                cpu_total += cpu
                if pctime > 0 and (oldest_ctime is None or pctime < oldest_ctime):
                    oldest_ctime = pctime
            uptime = max(0.0, now - oldest_ctime) if oldest_ctime else 0.0
            result[group] = ProcessMetrics(
                running=bool(pids),
                pids=pids,
                uptime_sec=uptime,
                ram_mb=round(ram_bytes / (1024 * 1024), 1),
                cpu_pct=round(max(0.0, cpu_total), 1),
            )
        return result


def format_uptime(sec: float) -> str:
    if sec <= 0:
        return "—"
    total = int(sec)
    if total < 60:
        return f"{total}с"
    mins, _ = divmod(total, 60)
    hours, rem_m = divmod(mins, 60)
    if hours == 0:
        return f"{rem_m}м"
    days, rem_h = divmod(hours, 24)
    if days == 0:
        return f"{rem_h}ч {rem_m}м"
    return f"{days}д {rem_h}ч"


_BYTE_UNITS = {
    "b": 1,
    "kb": 1024,
    "kib": 1024,
    "mb": 1024 ** 2,
    "mib": 1024 ** 2,
    "gb": 1024 ** 3,
    "gib": 1024 ** 3,
}


def parse_byte_size(text: str) -> Optional[int]:
    if not text:
        return None
    m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]+)\s*", text)
    if not m:
        return None
    num = float(m.group(1))
    unit = _BYTE_UNITS.get(m.group(2).lower())
    if unit is None:
        return None
    return int(round(num * unit))


def compute_ws_share_pct(ws: int, cf: int) -> Optional[float]:
    total = max(0, int(ws)) + max(0, int(cf))
    if total <= 0:
        return None
    return round((max(0, int(ws)) * 100.0) / total, 1)


def format_speed(bps: float) -> str:
    val = max(0.0, float(bps))
    if val < 1024:
        return f"{int(round(val))} B/s"
    if val < 1024 * 1024:
        return f"{val / 1024.0:.1f} KB/s"
    return f"{val / (1024.0 * 1024.0):.2f} MB/s"


class TgTrafficTracker:
    """Computes live TG WS Proxy throughput (bytes/sec) from cumulative log counters."""

    def __init__(self) -> None:
        self._prev: Optional[tuple[float, int, int]] = None
        self._last_rate: tuple[float, float, float] = (0.0, 0.0, 0.0)

    def update(self, up_bytes: Optional[int], down_bytes: Optional[int], now: Optional[float] = None) -> tuple[float, float, float]:
        ts = time.monotonic() if now is None else float(now)
        if up_bytes is None or down_bytes is None:
            self._prev = None
            self._last_rate = (0.0, 0.0, 0.0)
            return self._last_rate

        cur_up = max(0, int(up_bytes))
        cur_down = max(0, int(down_bytes))
        if self._prev is None:
            self._prev = (ts, cur_up, cur_down)
            self._last_rate = (0.0, 0.0, 0.0)
            return self._last_rate

        prev_ts, prev_up, prev_down = self._prev
        dt = ts - prev_ts
        if cur_up < prev_up or cur_down < prev_down:
            self._prev = (ts, cur_up, cur_down)
            self._last_rate = (0.0, 0.0, 0.0)
            return self._last_rate

        if cur_up == prev_up and cur_down == prev_down:
            if dt > 35.0:
                self._prev = (ts, cur_up, cur_down)
                self._last_rate = (0.0, 0.0, 0.0)
            return self._last_rate

        self._prev = (ts, cur_up, cur_down)
        if dt <= 0.05:
            return self._last_rate

        up_bps = (cur_up - prev_up) / dt
        down_bps = (cur_down - prev_down) / dt
        self._last_rate = (up_bps, down_bps, up_bps + down_bps)
        return self._last_rate


def probe_service_pulse() -> dict[str, ServicePulseSample]:
    ts = time.time()
    out: dict[str, ServicePulseSample] = {}
    with ThreadPoolExecutor(max_workers=len(PULSE_TARGETS)) as pool:
        futs = {pool.submit(bk._probe_url_quick, url): (key, label) for key, label, url in PULSE_TARGETS}
        for fut in as_completed(futs):
            key, label = futs[fut]
            try:
                ok_p, sec = fut.result()
            except Exception:
                ok_p, sec = False, 0.0
            ms = max(1, int(round(sec * 1000))) if ok_p else 0
            out[key] = ServicePulseSample(key=key, label=label, ok=ok_p, ms=ms, timestamp=ts)
    return out


class MetricsHistory:
    """In-memory ring buffer storing numeric telemetry series for sparkline plots."""

    def __init__(self, max_points: int = 30) -> None:
        self.max_points = max(2, int(max_points))
        self._series: dict[str, deque[Optional[float]]] = {}

    def push(self, name: str, value: Optional[float]) -> None:
        buf = self._series.get(name)
        if buf is None:
            buf = deque(maxlen=self.max_points)
            self._series[name] = buf
        buf.append(float(value) if value is not None else None)

    def values(self, name: str) -> list[Optional[float]]:
        buf = self._series.get(name)
        return list(buf) if buf is not None else []

    def stats(self, name: str) -> tuple[Optional[float], Optional[float], Optional[float]]:
        pts = self.values(name)
        if not pts:
            return None, None, None
        last_val = pts[-1]
        valid = [v for v in pts if v is not None]
        if not valid:
            return last_val, None, None
        avg_val = round(sum(valid) / len(valid), 1)
        min_val = round(min(valid), 1)
        return last_val, avg_val, min_val


def load_strategy_history(path: Path = STRATEGY_HISTORY_PATH) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []
    except Exception:
        return []


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        if val is None or isinstance(val, bool):
            return default
        return int(val)
    except (TypeError, ValueError):
        return default


def record_strategy_benchmark(
    results: list[Any],
    path: Path = STRATEGY_HISTORY_PATH,
    max_entries: int = 40,
) -> list[dict[str, Any]]:
    if not results:
        return load_strategy_history(path)

    ranked = bk.rank_strategy_results(list(results))
    ts = int(time.time())
    existing = load_strategy_history(path)
    new_items: list[dict[str, Any]] = []
    for r in ranked[:3]:
        new_items.append(
            {
                "ts": ts,
                "bat_name": str(getattr(r, "bat_name", "")),
                "ok_count": _safe_int(getattr(r, "ok_count", 0), 0),
                "total_count": max(1, _safe_int(getattr(r, "total_count", 1), 1)),
                "avg_ms": _safe_int(getattr(r, "avg_ms", 0), 0),
                "details": str(getattr(r, "details", "")),
            }
        )

    combined = (new_items + existing)[: max(1, int(max_entries))]
    try:
        atomic_write_text(path, json.dumps(combined, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass
    return combined


def summarize_strategy_history(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict):
            continue
        bat = str(item.get("bat_name") or "").strip()
        if not bat:
            continue
        ok_cnt = max(0, _safe_int(item.get("ok_count", 0), 0))
        tot_cnt = max(1, _safe_int(item.get("total_count", 1), 1))
        avg_ms = max(0, _safe_int(item.get("avg_ms", 0), 0))
        ts = max(0, _safe_int(item.get("ts", 0), 0))
        pct = min(100.0, (ok_cnt * 100.0) / tot_cnt)

        g = grouped.setdefault(
            bat,
            {
                "bat_name": bat,
                "runs": 0,
                "pct_sum": 0.0,
                "ms_list": [],
                "last_ts": 0,
            },
        )
        g["runs"] += 1
        g["pct_sum"] += pct
        if avg_ms > 0:
            g["ms_list"].append(avg_ms)
        if ts > g["last_ts"]:
            g["last_ts"] = ts

    summary: list[dict[str, Any]] = []
    for g in grouped.values():
        ms_list: list[int] = g["ms_list"]
        avg_ms = int(round(sum(ms_list) / len(ms_list))) if ms_list else 0
        best_ms = min(ms_list) if ms_list else 0
        summary.append(
            {
                "bat_name": g["bat_name"],
                "runs": g["runs"],
                "avg_ok_pct": int(round(g["pct_sum"] / g["runs"])),
                "avg_ms": avg_ms,
                "best_ms": best_ms,
                "last_ts": g["last_ts"],
            }
        )

    return sorted(
        summary,
        key=lambda x: (
            -x["avg_ok_pct"],
            x["avg_ms"] if x["avg_ms"] > 0 else 999999,
            -x["runs"],
            x["bat_name"].lower(),
        ),
    )


def clear_strategy_history(path: Path = STRATEGY_HISTORY_PATH) -> None:
    try:
        if path.is_file():
            path.unlink()
    except OSError:
        pass
