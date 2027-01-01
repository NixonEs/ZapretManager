"""Smart subscription metadata parsing, formatting, and fastest-node selection.

Pure stdlib module with zero external dependencies.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import time
from typing import Any, Optional

DEFAULT_SUB_TTL_SEC = 6 * 3600


@dataclass
class SubscriptionInfo:
    """Metadata captured from subscription HTTP response headers."""

    url: str
    upload_bytes: int = 0
    download_bytes: int = 0
    total_bytes: int = 0
    expire_ts: Optional[int] = None
    updated_at: float = 0.0
    title: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "upload_bytes": int(self.upload_bytes or 0),
            "download_bytes": int(self.download_bytes or 0),
            "total_bytes": int(self.total_bytes or 0),
            "expire_ts": int(self.expire_ts) if self.expire_ts is not None else None,
            "updated_at": float(self.updated_at or 0.0),
            "title": str(self.title or ""),
        }

    @classmethod
    def from_dict(cls, url: str, data: dict[str, Any]) -> "SubscriptionInfo":
        def _as_int(val: Any, default: int = 0) -> int:
            try:
                return max(0, int(val))
            except (TypeError, ValueError):
                return default

        expire_raw = data.get("expire_ts")
        expire_ts: Optional[int] = None
        if expire_raw is not None:
            try:
                parsed_exp = int(expire_raw)
                if parsed_exp > 0:
                    expire_ts = parsed_exp
            except (TypeError, ValueError):
                expire_ts = None

        try:
            updated_at = float(data.get("updated_at") or 0.0)
        except (TypeError, ValueError):
            updated_at = 0.0

        return cls(
            url=str(data.get("url") or url),
            upload_bytes=_as_int(data.get("upload_bytes"), 0),
            download_bytes=_as_int(data.get("download_bytes"), 0),
            total_bytes=_as_int(data.get("total_bytes"), 0),
            expire_ts=expire_ts,
            updated_at=updated_at,
            title=str(data.get("title") or "").strip(),
        )


def parse_subscription_userinfo(header_value: str) -> dict[str, int]:
    """Parse HTTP Subscription-Userinfo header case-insensitively.

    Example: ``"upload=123; download=456; total=1000; expire=1800000000"``
    Malformed tokens and non-integer values are safely ignored.
    """
    if not header_value or not isinstance(header_value, str):
        return {}
    allowed_keys = ("upload", "download", "total", "expire")
    result: dict[str, int] = {}
    for token in header_value.replace(",", ";").split(";"):
        part = token.strip()
        if not part or "=" not in part:
            continue
        raw_key, raw_val = part.split("=", 1)
        key = raw_key.strip().lower()
        if key not in allowed_keys:
            continue
        val_str = raw_val.strip()
        if not val_str:
            continue
        try:
            parsed = int(float(val_str)) if "." in val_str else int(val_str)
        except (TypeError, ValueError):
            continue
        if parsed < 0:
            continue
        result[key] = parsed
    return result


def decode_profile_title(header_value: str) -> str:
    """Decode Profile-Title header, supporting optional ``base64:`` prefix."""
    if not header_value or not isinstance(header_value, str):
        return ""
    raw = header_value.strip()
    if raw.lower().startswith("base64:"):
        b64_part = raw[7:].strip()
        if not b64_part:
            return ""
        # Pad base64 string if missing trailing '=' characters.
        pad = (-len(b64_part)) % 4
        if pad:
            b64_part += "=" * pad
        try:
            decoded = base64.b64decode(b64_part, validate=False).decode("utf-8", errors="ignore").strip()
            if decoded:
                return decoded
        except Exception:
            return ""
    return raw


def _format_bytes_gb(num_bytes: int) -> str:
    val = max(0, int(num_bytes or 0))
    gib = val / (1024.0 ** 3)
    if gib >= 1024.0:
        return f"{gib / 1024.0:.1f} TB"
    if val == 0:
        return "0.0 GB"
    if gib < 0.1:
        mib = val / (1024.0 ** 2)
        if mib >= 0.1:
            return f"{mib:.1f} MB"
        kib = val / 1024.0
        return f"{kib:.0f} KB"
    return f"{gib:.1f} GB"


def format_subscription_summary(info: SubscriptionInfo) -> str:
    """Format a concise Russian quota and expiry summary for a subscription."""
    parts: list[str] = []
    title = (info.title or "").strip()
    if title:
        parts.append(title)

    used = max(0, int(info.upload_bytes or 0)) + max(0, int(info.download_bytes or 0))
    total = max(0, int(info.total_bytes or 0))

    if total > 0:
        remaining = max(0, total - used)
        used_str = _format_bytes_gb(used)
        total_str = _format_bytes_gb(total)
        rem_str = _format_bytes_gb(remaining)
        parts.append(f"Трафик: {used_str} / {total_str} (осталось {rem_str})")
    elif used > 0:
        parts.append(f"Трафик: {_format_bytes_gb(used)}")

    if info.expire_ts is not None and int(info.expire_ts) > 0:
        try:
            dt = datetime.fromtimestamp(int(info.expire_ts), tz=timezone.utc)
            parts.append(f"до {dt.strftime('%Y-%m-%d')}")
        except (OSError, OverflowError, ValueError):
            pass

    if not parts:
        return "Подписка без данных о квоте"
    return " • ".join(parts)


def profile_latency_key(profile: dict[str, Any]) -> str:
    """Return the latency map key matching ``vpn_latency.probe_nodes_latency``."""
    if not isinstance(profile, dict):
        return ""
    return str(profile.get("id") or profile.get("name") or "")


def pick_fastest_profile_index(
    profiles: list[dict],
    latency_map: dict[str, Optional[int]],
) -> Optional[int]:
    """Return the index of the reachable profile with lowest non-None latency ms."""
    if not profiles or not latency_map:
        return None
    best_idx: Optional[int] = None
    best_ms: Optional[float] = None
    for idx, prof in enumerate(profiles):
        key = profile_latency_key(prof)
        if not key or key not in latency_map:
            continue
        ms = latency_map.get(key)
        if ms is None or isinstance(ms, bool):
            continue
        if not isinstance(ms, (int, float)) or ms < 0:
            continue
        if best_ms is None or ms < best_ms:
            best_ms = float(ms)
            best_idx = idx
    return best_idx


def is_subscription_stale(
    updated_at: float,
    now: Optional[float] = None,
    ttl_sec: float = DEFAULT_SUB_TTL_SEC,
) -> bool:
    """Return True if a subscription timestamp is missing or older than ``ttl_sec``."""
    try:
        ts = float(updated_at or 0.0)
    except (TypeError, ValueError):
        return True
    if ts <= 0.0:
        return True
    current = time.time() if now is None else float(now)
    return (current - ts) >= float(ttl_sec)
