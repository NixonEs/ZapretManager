"""Pure-Python RFC 7748 X25519 keygen and Cloudflare WARP 1-click registration."""
from __future__ import annotations

import base64
import datetime as _dt
import json
import os
import secrets
import string
import urllib.error
import urllib.request
from urllib.parse import urlsplit

_P = 2**255 - 19
_A24 = 121665
_BASEPOINT_U = (9).to_bytes(32, "little")
_WARP_REG_URL = "https://api.cloudflareclient.com/v0a2158/reg"
_ID_ALPHABET = string.ascii_letters + string.digits + "-_"


def _clamp_private(raw: bytes) -> bytes:
    if len(raw) != 32:
        raise ValueError("X25519 private key must be 32 bytes")
    arr = bytearray(raw)
    arr[0] &= 248
    arr[31] &= 127
    arr[31] |= 64
    return bytes(arr)


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    dummy = swap * ((x_2 - x_3) % _P)
    x_2 = (x_2 - dummy) % _P
    x_3 = (x_3 + dummy) % _P
    return x_2, x_3


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 X25519 scalar multiplication on Curve25519."""
    if len(k) != 32 or len(u) != 32:
        raise ValueError("X25519 inputs must be 32 bytes")
    scalar = int.from_bytes(_clamp_private(k), "little")
    u_arr = bytearray(u)
    u_arr[31] &= 127
    x_1 = int.from_bytes(u_arr, "little") % _P

    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (scalar >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        a = (x_2 + z_2) % _P
        aa = (a * a) % _P
        b = (x_2 - z_2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x_3 + z_3) % _P
        d = (x_3 - z_3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x_3 = pow(da + cb, 2, _P)
        z_3 = (x_1 * pow(da - cb, 2, _P)) % _P
        x_2 = (aa * bb) % _P
        z_2 = (e * (aa + _A24 * e)) % _P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)

    result = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return result.to_bytes(32, "little")


def generate_x25519_keypair() -> tuple[str, str]:
    """Generate a clamped RFC 7748 X25519 keypair as base64 (private_b64, public_b64)."""
    private_bytes = _clamp_private(os.urandom(32))
    public_bytes = x25519(private_bytes, _BASEPOINT_U)
    return (
        base64.b64encode(private_bytes).decode("ascii"),
        base64.b64encode(public_bytes).decode("ascii"),
    )


def _rand_token(length: int) -> str:
    return "".join(secrets.choice(_ID_ALPHABET) for _ in range(length))


def register_cloudflare_warp(timeout: float = 12.0) -> tuple[bool, dict, str]:
    """Register a free Cloudflare WARP device and return a WireGuard profile dict."""
    priv_b64, pub_b64 = generate_x25519_keypair()
    install_id = _rand_token(22)
    fcm_token = f"{install_id}:APA91b{_rand_token(134)}"
    tos = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+00:00"

    payload = json.dumps(
        {
            "key": pub_b64,
            "install_id": install_id,
            "fcm_token": fcm_token,
            "tos": tos,
            "type": "Android",
            "model": "PC",
            "locale": "en_US",
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        _WARP_REG_URL,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=UTF-8",
            "User-Agent": "okhttp/3.12.1",
            "CF-Client-Version": "a-6.11-2223",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return False, {}, f"Cloudflare API вернул HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, {}, f"Ошибка сети при регистрации WARP: {exc}"

    try:
        data = json.loads(raw_body)
        cfg = data["config"]
        peer = cfg["peers"][0]
        peer_pub = str(peer["public_key"]).strip()
        endpoint_raw = str(peer["endpoint"].get("host") or peer["endpoint"].get("v4") or "").strip()
        if not endpoint_raw:
            raise ValueError("Пустой endpoint WARP")
        parsed_ep = urlsplit("//" + endpoint_raw)
        endpoint_host = parsed_ep.hostname or ""
        endpoint_port = parsed_ep.port or 2408
        if not endpoint_host:
            raise ValueError("Некорректный адрес endpoint WARP")

        iface_addrs = cfg["interface"]["addresses"]
        addresses: list[str] = []
        v4 = str(iface_addrs.get("v4") or "").strip()
        v6 = str(iface_addrs.get("v6") or "").strip()
        if v4:
            addresses.append(v4 if "/" in v4 else f"{v4}/32")
        if v6:
            addresses.append(v6 if "/" in v6 else f"{v6}/128")
        if not addresses:
            raise ValueError("Пустые адреса интерфейса WARP")
        if not peer_pub:
            raise ValueError("Пустой public_key WARP")
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as exc:
        return False, {}, f"Некорректный ответ Cloudflare WARP: {exc}"

    profile = {
        "name": "Cloudflare WARP",
        "kind": "wireguard",
        "node": {
            "type": "wireguard",
            "tag": "vpn",
            "address": addresses,
            "private_key": priv_b64,
            "mtu": 1280,
            "peers": [
                {
                    "address": endpoint_host,
                    "port": endpoint_port,
                    "public_key": peer_pub,
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                }
            ],
        },
    }
    return True, profile, f"Cloudflare WARP зарегистрирован ({endpoint_host}:{endpoint_port})"
