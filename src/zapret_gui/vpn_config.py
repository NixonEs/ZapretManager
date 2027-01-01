import base64
import configparser
import ipaddress
import json
import re
import subprocess
from urllib.parse import parse_qs, unquote, urlsplit


DEFAULT_DIRECT_SITES = tuple('''
gosuslugi.ru nalog.gov.ru nalog.ru mos.ru pochta.ru vk.com vk.ru
vkvideo.ru userapi.com vk-cdn.net vkuser.net mycdn.me mail.ru imgsmail.ru
max.ru rustore.ru rutube.ru ok.ru odnoklassniki.ru dzen.ru sber.ru
sberbank.ru sberbank.com tbank.ru tinkoff.ru alfabank.ru vtb.ru gazprombank.ru
psbank.ru raiffeisen.ru pochtabank.ru yoomoney.ru sbp.ru nspk.ru wildberries.ru
wb.ru wbstatic.net wbbasket.ru ozon.ru ozonusercontent.com ozonstatic.cn ozonfresh.ru
lamoda.ru megamarket.ru sbermegamarket.ru goods.ru avito.ru avito.st avitocdn.ru
samokat.ru vkusvill.ru lenta.com magnit.ru perekrestok.ru 5ka.ru dns-shop.ru
mvideo.ru eldorado.ru goldapple.ru kinopoisk.ru ivi.ru start.ru kion.ru
wink.ru okko.tv 2gis.ru 2gis.com hh.ru yandex.ru yandex.com
ya.ru yastatic.net yandex.net eda.yandex.ru lavka.yandex.ru market.yandex.ru dostavka.yandex.ru
litres.ru rzd.ru aeroflot.ru s7.ru flyredwings.com utair.ru pobeda.aero
aviasales.ru tutu.ru cian.ru mts.ru megafon.ru beeline.ru t2.ru
rt.ru
'''.split())


ADBLOCK_RULE_SETS = {
    "adguard": "https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/adguard-dns-filter.srs",
    "oisd": "https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/oisd-big.srs",
    "hagezi": "https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/hagezi-normal.srs",
}


_AWG_KEYS = frozenset((
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
    "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
    "header_protection_key",
))

_SUPPORTED_OUTBOUND_TYPES = frozenset((
    "vless", "vmess", "trojan", "shadowsocks",
    "hysteria", "hysteria2", "tuic", "wireguard",
))

_XHTTP_MODES = frozenset(("auto", "packet-up", "stream-up", "stream-one"))


def values(s):
    return [v.strip() for v in s.split(",") if v.strip()]


def _b64_decode(raw: str) -> bytes:
    cleaned = "".join(raw.split())
    if not cleaned:
        raise ValueError("Пустая base64-строка")
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except Exception:
        return base64.b64decode(padded)


def _parse_port_ranges(mport: str) -> list[str]:
    ranges: list[str] = []
    for part in values(mport):
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s.strip()), int(hi_s.strip())
        elif ":" in part:
            lo_s, hi_s = part.split(":", 1)
            lo, hi = int(lo_s.strip()), int(hi_s.strip())
        else:
            lo = hi = int(part)
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
            raise ValueError(f"Некорректный диапазон портов: {part}")
        ranges.append(f"{lo}:{hi}")
    return ranges


def _build_transport(transport: str, default_host: str, path: str = "/", host: str = "", service_name: str = "", mode: str = "auto") -> dict | None:
    t = (transport or "tcp").strip().lower()
    if t in ("", "tcp", "raw", "none"):
        return None
    if t == "ws":
        return dict(
            type="ws",
            path=path or "/",
            headers={"Host": host or default_host},
        )
    if t == "grpc":
        return dict(type="grpc", service_name=service_name or "")
    if t == "httpupgrade":
        return dict(
            type="httpupgrade",
            host=host or default_host,
            path=path or "/",
        )
    if t == "xhttp":
        m = (mode or "auto").strip().lower()
        if m not in _XHTTP_MODES:
            m = "auto"
        return dict(
            type="xhttp",
            host=host or default_host,
            path=path or "/",
            mode=m,
        )
    if t in ("http", "h2"):
        out: dict = dict(type="http", path=path or "/")
        eff_host = host or default_host
        if eff_host:
            out["host"] = [eff_host]
        return out
    raise ValueError("Неподдерживаемый транспорт " + transport)


def _build_tls(
    enabled: bool,
    server_name: str,
    fp: str = "",
    alpn: str | list[str] = "",
    reality_pbk: str = "",
    reality_sid: str = "",
    insecure: bool = False,
) -> dict | None:
    if not enabled:
        return None
    tls: dict = dict(enabled=True, server_name=server_name)
    if fp or reality_pbk:
        tls["utls"] = dict(enabled=True, fingerprint=fp or "chrome")
    if reality_pbk:
        tls["reality"] = dict(enabled=True, public_key=reality_pbk, short_id=reality_sid or "")
    if alpn:
        alpn_list = list(alpn) if isinstance(alpn, (list, tuple)) else values(str(alpn))
        if alpn_list:
            tls["alpn"] = alpn_list
    if insecure:
        tls["insecure"] = True
    return tls


def wireguard(text):
    blocks = re.split(r"(?im)^\s*\[Peer\]\s*(?:#.*)?$", text)
    if len(blocks) < 2:
        raise ValueError("В конфиге отсутствует Peer")

    def section(raw):
        parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#",))
        parser.read_string(raw)
        return parser[parser.sections()[0]]

    interface = section(blocks[0])
    peers = []
    for block in blocks[1:]:
        peer = section("[Peer]\n" + block)
        endpoint = urlsplit("//" + peer["Endpoint"])
        if not endpoint.hostname or not endpoint.port:
            raise ValueError("Проверьте Endpoint")
        item = dict(
            address=endpoint.hostname,
            port=endpoint.port,
            public_key=peer["PublicKey"],
            allowed_ips=values(peer["AllowedIPs"]),
        )
        if peer.get("PresharedKey"):
            item["pre_shared_key"] = peer["PresharedKey"]
        if peer.get("PersistentKeepalive"):
            item["persistent_keepalive_interval"] = int(peer["PersistentKeepalive"])
        peers.append(item)
    node = dict(
        type="wireguard",
        tag="vpn",
        address=values(interface["Address"]),
        private_key=interface["PrivateKey"],
        mtu=int(interface.get("MTU", 1280)),
        peers=peers,
    )
    for key in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4"):
        raw_val = (interface.get(key) or "").strip()
        if raw_val:
            node[key] = int(raw_val)
    for key in ("h1", "h2", "h3", "h4"):
        raw_val = (interface.get(key) or "").strip()
        if raw_val:
            node[key] = int(raw_val) if raw_val.isdigit() else raw_val
    for key in ("i1", "i2", "i3", "i4", "i5"):
        raw_val = (interface.get(key) or "").strip()
        if raw_val:
            node[key] = raw_val
    for conf_key, json_key in (
        ("ContentPaddingAddition", "content_padding_addition"),
        ("RekeyAfterTime", "rekey_after_time"),
        ("RekeyTimeout", "rekey_timeout"),
        ("RejectAfterTime", "reject_after_time"),
        ("KeepaliveTimeout", "keepalive_timeout"),
        ("MaxHandshakeAttempts", "max_handshake_attempts"),
    ):
        raw_val = (interface.get(conf_key) or "").strip()
        if raw_val:
            node[json_key] = int(raw_val) if raw_val.isdigit() else raw_val
    hpk_raw = (interface.get("HeaderProtectionKey") or "").strip()
    if hpk_raw:
        try:
            hpk_bytes = base64.b64decode(hpk_raw, validate=True)
        except Exception:
            hpk_bytes = b""
        if not (hpk_bytes and all(b == 0 for b in hpk_bytes)):
            node["header_protection_key"] = hpk_raw
    for conf_key, json_key in (("RandomTrailers", "random_trailers"), ("DisableCookies", "disable_cookies")):
        raw_val = (interface.get(conf_key) or "").strip().lower()
        if raw_val:
            if raw_val in ("on", "true", "1", "yes"):
                node[json_key] = True
            elif raw_val in ("off", "false", "0", "no"):
                node[json_key] = False
            else:
                raise ValueError(f"Некорректное значение {conf_key}: {raw_val}")
    return node


amneziawg = wireguard


def _parse_vmess_link(raw: str) -> dict:
    payload = raw[len("vmess://"):].strip()
    if "#" in payload:
        payload = payload.split("#", 1)[0].strip()
    data = json.loads(_b64_decode(payload).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Некорректный JSON в ссылке VMess")
    host = str(data.get("add") or "").strip()
    uuid = str(data.get("id") or "").strip()
    port = int(data.get("port") or 443)
    if not host or not uuid:
        raise ValueError("Ссылка VMess без сервера или UUID")
    node: dict = dict(
        type="vmess",
        tag="vpn",
        server=host,
        server_port=port,
        uuid=uuid,
        alter_id=int(data.get("aid") or 0),
        security=str(data.get("scy") or "auto"),
    )
    net = str(data.get("net") or "tcp").strip().lower()
    t_host = str(data.get("host") or "").strip()
    t_path = str(data.get("path") or "/").strip()
    if net == "grpc":
        transport = _build_transport("grpc", host, service_name=t_path)
    else:
        transport = _build_transport(net, host, path=t_path, host=t_host)
    if transport:
        node["transport"] = transport
    sni = str(data.get("sni") or t_host or host).strip()
    tls_flag = str(data.get("tls") or "").strip().lower() in ("tls", "1", "true")
    tls = _build_tls(
        enabled=tls_flag,
        server_name=sni,
        fp=str(data.get("fp") or "").strip(),
        alpn=str(data.get("alpn") or "").strip(),
    )
    if tls:
        node["tls"] = tls
    name = str(data.get("ps") or "").strip() or host
    return dict(name=name, kind="vmess", node=node)


def _parse_ss_link(raw: str) -> dict:
    rest = raw[len("ss://"):].strip()
    fragment = ""
    if "#" in rest:
        rest, fragment = rest.split("#", 1)
    if "?" in rest:
        rest, _query = rest.split("?", 1)
    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
        if ":" in userinfo and not re.fullmatch(r"[A-Za-z0-9+/=_-]+", userinfo):
            creds = unquote(userinfo)
        else:
            try:
                creds = _b64_decode(unquote(userinfo)).decode("utf-8")
            except Exception:
                creds = unquote(userinfo)
        if ":" not in creds:
            raise ValueError("Некорректные учётные данные Shadowsocks")
        method, password = creds.split(":", 1)
        uri = urlsplit("//" + hostport)
        host, port = uri.hostname, uri.port
    else:
        decoded = _b64_decode(rest).decode("utf-8")
        if "@" not in decoded:
            raise ValueError("Некорректная legacy-ссылка Shadowsocks")
        creds, hostport = decoded.rsplit("@", 1)
        if ":" not in creds:
            raise ValueError("Некорректные учётные данные Shadowsocks")
        method, password = creds.split(":", 1)
        uri = urlsplit("//" + hostport)
        host, port = uri.hostname, uri.port
    if not host or not port or not method:
        raise ValueError("Ссылка Shadowsocks без сервера, порта или метода")
    node = dict(
        type="shadowsocks",
        tag="vpn",
        server=host,
        server_port=int(port),
        method=method.strip(),
        password=password,
    )
    name = unquote(fragment).strip() or host
    return dict(name=name, kind="shadowsocks", node=node)


def link(raw):
    raw = raw.strip()
    lower = raw.lower()
    if lower.startswith("vmess://"):
        return _parse_vmess_link(raw)
    if lower.startswith("ss://"):
        return _parse_ss_link(raw)

    uri = urlsplit(raw)
    scheme = uri.scheme.lower()
    q = {k: v[-1] for k, v in parse_qs(uri.query).items()}
    item = dict(tag="vpn", server=uri.hostname, server_port=uri.port or 443)
    if not uri.hostname or (not uri.username and scheme != "hysteria"):
        raise ValueError("Ссылка без сервера или учётных данных")

    if scheme == "vless":
        item.update(type="vless", uuid=unquote(uri.username))
        if q.get("flow"):
            item["flow"] = q["flow"]
        transport = _build_transport(
            q.get("type", "tcp"),
            uri.hostname,
            path=q.get("path", "/"),
            host=q.get("host", ""),
            service_name=q.get("serviceName", ""),
            mode=q.get("mode", "auto"),
        )
        if transport:
            item["transport"] = transport
        sec = q.get("security", "")
        if sec in ("tls", "reality"):
            item["tls"] = _build_tls(
                enabled=True,
                server_name=q.get("sni", uri.hostname),
                fp=q.get("fp", ""),
                alpn=q.get("alpn", ""),
                reality_pbk=q["pbk"] if sec == "reality" else "",
                reality_sid=q.get("sid", "") if sec == "reality" else "",
            )
    elif scheme == "trojan":
        password = unquote(uri.netloc.rsplit("@", 1)[0])
        if not password:
            raise ValueError("Ссылка Trojan без пароля")
        item.update(type="trojan", password=password)
        transport = _build_transport(
            q.get("type", "tcp"),
            uri.hostname,
            path=q.get("path", "/"),
            host=q.get("host", ""),
            service_name=q.get("serviceName", ""),
            mode=q.get("mode", "auto"),
        )
        if transport:
            item["transport"] = transport
        sec = q.get("security", "tls").lower()
        if sec != "none":
            item["tls"] = _build_tls(
                enabled=True,
                server_name=q.get("sni", uri.hostname),
                fp=q.get("fp", ""),
                alpn=q.get("alpn", ""),
                insecure=q.get("allowInsecure", q.get("insecure", "")).lower() in ("1", "true"),
            )
    elif scheme == "tuic":
        userinfo = uri.netloc.rsplit("@", 1)[0]
        if ":" in userinfo:
            tuic_uuid, tuic_pw = userinfo.split(":", 1)
            tuic_uuid, tuic_pw = unquote(tuic_uuid), unquote(tuic_pw)
        else:
            tuic_uuid, tuic_pw = unquote(userinfo), ""
        if not tuic_uuid:
            raise ValueError("Ссылка TUIC без UUID")
        item.update(type="tuic", uuid=tuic_uuid, password=tuic_pw)
        if q.get("congestion_control"):
            item["congestion_control"] = q["congestion_control"]
        if q.get("udp_relay_mode"):
            item["udp_relay_mode"] = q["udp_relay_mode"]
        item["tls"] = _build_tls(
            enabled=True,
            server_name=q.get("sni", uri.hostname),
            alpn=q.get("alpn", ""),
            insecure=q.get("allow_insecure", q.get("allowInsecure", "")).lower() in ("1", "true"),
        )
    elif scheme in ("hysteria", "hysteria2", "hy2"):
        item.update(
            type="hysteria" if scheme == "hysteria" else "hysteria2",
            tls=_build_tls(
                enabled=True,
                server_name=q.get("sni", uri.hostname),
                alpn=q.get("alpn", ""),
                insecure=q.get("insecure", "").lower() in ("1", "true"),
            ),
        )
        if scheme == "hysteria":
            item.update(
                auth_str=q.get("auth", unquote(uri.username or "")),
                up_mbps=int(q.get("upmbps", 10)),
                down_mbps=int(q.get("downmbps", 50)),
            )
        else:
            item["password"] = unquote(uri.netloc.rsplit("@", 1)[0])
            if q.get("obfs"):
                item["obfs"] = dict(type=q["obfs"], password=q.get("obfs-password", ""))
            if q.get("mport"):
                item["server_ports"] = _parse_port_ranges(q["mport"])
    else:
        raise ValueError("Неизвестный протокол")
    return dict(name=unquote(uri.fragment) or uri.hostname, kind=item["type"], node=item)


def subscription(text):
    if "://" not in text:
        encoded = "".join(text.split())
        text = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()
    profiles = []
    skipped = 0
    for line in text.splitlines():
        if line.strip():
            try:
                profiles.append(link(line.strip()))
            except (ValueError, KeyError):
                skipped += 1
    if not profiles:
        raise ValueError("Нет поддерживаемых узлов в подписке")
    return profiles, skipped


def _unquote_yaml_scalar(raw: str):
    val = raw.strip()
    if not val or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_unquote_yaml_scalar(x) for x in _split_top_level(inner, ",")]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
        elif ch in ("{", "["):
            depth += 1
            buf.append(ch)
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_yaml_flow_dict(text: str) -> dict:
    inner = text.strip()[1:-1].strip()
    out: dict = {}
    if not inner:
        return out
    for item in _split_top_level(inner, ","):
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        k = k.strip().strip("\"'")
        vs = v.strip()
        if vs.startswith("{") and vs.endswith("}"):
            out[k] = _parse_yaml_flow_dict(vs)
        else:
            out[k] = _unquote_yaml_scalar(vs)
    return out


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if ch in ('"', "'"):
            quote = None if quote == ch else (ch if quote is None else quote)
        elif ch == "#" and quote is None and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _parse_clash_proxies(text: str) -> list[dict]:
    lines = text.splitlines()
    start_idx = None
    for i, raw in enumerate(lines):
        if re.match(r"^proxies\s*:\s*(?:#.*)?$", raw):
            start_idx = i + 1
            break
    if start_idx is None:
        return []

    proxies: list[dict] = []
    cur: dict | None = None
    cur_sub_key: str | None = None
    cur_sub_indent: int = 0
    item_indent: int | None = None

    def flush():
        nonlocal cur, cur_sub_key
        if cur:
            proxies.append(cur)
        cur = None
        cur_sub_key = None

    for raw in lines[start_idx:]:
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()
        # End of top-level proxies section
        if indent == 0 and not stripped.startswith("-"):
            break
        if stripped.startswith("- ") or stripped == "-":
            flush()
            item_indent = indent
            rest = stripped[1:].strip()
            if rest.startswith("{") and rest.endswith("}"):
                cur = _parse_yaml_flow_dict(rest)
                flush()
                continue
            cur = {}
            if ":" in rest:
                k, v = rest.split(":", 1)
                k = k.strip().strip("\"'")
                vs = v.strip()
                if vs:
                    cur[k] = _parse_yaml_flow_dict(vs) if (vs.startswith("{") and vs.endswith("}")) else _unquote_yaml_scalar(vs)
                else:
                    cur[k] = {}
                    cur_sub_key = k
                    cur_sub_indent = indent + 2
            continue
        if cur is None or item_indent is None:
            continue
        if ":" not in stripped:
            continue
        k, v = stripped.split(":", 1)
        k = k.strip().strip("\"'")
        vs = v.strip()
        if cur_sub_key and indent > cur_sub_indent - 1 and indent > item_indent + 2:
            if not isinstance(cur.get(cur_sub_key), dict):
                cur[cur_sub_key] = {}
            cur[cur_sub_key][k] = _parse_yaml_flow_dict(vs) if (vs.startswith("{") and vs.endswith("}")) else _unquote_yaml_scalar(vs)
        else:
            cur_sub_key = None
            if not vs:
                cur[k] = {}
                cur_sub_key = k
                cur_sub_indent = indent + 1
            elif vs.startswith("{") and vs.endswith("}"):
                cur[k] = _parse_yaml_flow_dict(vs)
            else:
                cur[k] = _unquote_yaml_scalar(vs)
    flush()
    return proxies


def _clash_proxy_to_profile(entry: dict) -> dict:
    ptype = str(entry.get("type") or "").strip().lower()
    name = str(entry.get("name") or entry.get("server") or ptype).strip()
    server = str(entry.get("server") or "").strip()
    port = int(entry.get("port") or 443)
    if not server:
        raise ValueError("Clash proxy без server")

    if ptype == "vless":
        node: dict = dict(
            type="vless", tag="vpn", server=server, server_port=port,
            uuid=str(entry["uuid"]),
        )
        if entry.get("flow"):
            node["flow"] = str(entry["flow"])
        net = str(entry.get("network") or "tcp").lower()
        ws_opts = entry.get("ws-opts") or {}
        grpc_opts = entry.get("grpc-opts") or {}
        headers = ws_opts.get("headers") if isinstance(ws_opts, dict) else {}
        host = (headers or {}).get("Host", "") if isinstance(headers, dict) else ""
        transport = _build_transport(
            net, server,
            path=str(ws_opts.get("path", "/")) if isinstance(ws_opts, dict) else "/",
            host=str(host or ""),
            service_name=str(grpc_opts.get("grpc-service-name", "")) if isinstance(grpc_opts, dict) else "",
        )
        if transport:
            node["transport"] = transport
        if entry.get("tls"):
            ro = entry.get("reality-opts") or {}
            node["tls"] = _build_tls(
                enabled=True,
                server_name=str(entry.get("servername") or entry.get("sni") or server),
                fp=str(entry.get("client-fingerprint") or ""),
                alpn=entry.get("alpn") or "",
                reality_pbk=str(ro.get("public-key") or "") if isinstance(ro, dict) else "",
                reality_sid=str(ro.get("short-id") or "") if isinstance(ro, dict) else "",
                insecure=bool(entry.get("skip-cert-verify")),
            )
        return dict(name=name, kind="vless", node=node)

    if ptype == "vmess":
        node = dict(
            type="vmess", tag="vpn", server=server, server_port=port,
            uuid=str(entry["uuid"]),
            alter_id=int(entry.get("alterId") or 0),
            security=str(entry.get("cipher") or "auto"),
        )
        net = str(entry.get("network") or "tcp").lower()
        ws_opts = entry.get("ws-opts") or {}
        grpc_opts = entry.get("grpc-opts") or {}
        headers = ws_opts.get("headers") if isinstance(ws_opts, dict) else {}
        host = (headers or {}).get("Host", "") if isinstance(headers, dict) else ""
        transport = _build_transport(
            net, server,
            path=str(ws_opts.get("path", "/")) if isinstance(ws_opts, dict) else "/",
            host=str(host or ""),
            service_name=str(grpc_opts.get("grpc-service-name", "")) if isinstance(grpc_opts, dict) else "",
        )
        if transport:
            node["transport"] = transport
        if entry.get("tls"):
            node["tls"] = _build_tls(
                enabled=True,
                server_name=str(entry.get("servername") or entry.get("sni") or server),
                fp=str(entry.get("client-fingerprint") or ""),
                alpn=entry.get("alpn") or "",
                insecure=bool(entry.get("skip-cert-verify")),
            )
        return dict(name=name, kind="vmess", node=node)

    if ptype == "trojan":
        node = dict(
            type="trojan", tag="vpn", server=server, server_port=port,
            password=str(entry["password"]),
        )
        net = str(entry.get("network") or "tcp").lower()
        ws_opts = entry.get("ws-opts") or {}
        grpc_opts = entry.get("grpc-opts") or {}
        headers = ws_opts.get("headers") if isinstance(ws_opts, dict) else {}
        host = (headers or {}).get("Host", "") if isinstance(headers, dict) else ""
        transport = _build_transport(
            net, server,
            path=str(ws_opts.get("path", "/")) if isinstance(ws_opts, dict) else "/",
            host=str(host or ""),
            service_name=str(grpc_opts.get("grpc-service-name", "")) if isinstance(grpc_opts, dict) else "",
        )
        if transport:
            node["transport"] = transport
        node["tls"] = _build_tls(
            enabled=True,
            server_name=str(entry.get("sni") or entry.get("servername") or server),
            fp=str(entry.get("client-fingerprint") or ""),
            alpn=entry.get("alpn") or "",
            insecure=bool(entry.get("skip-cert-verify")),
        )
        return dict(name=name, kind="trojan", node=node)

    if ptype in ("ss", "shadowsocks"):
        node = dict(
            type="shadowsocks", tag="vpn", server=server, server_port=port,
            method=str(entry["cipher"]),
            password=str(entry["password"]),
        )
        return dict(name=name, kind="shadowsocks", node=node)

    if ptype in ("hysteria2", "hy2"):
        node = dict(
            type="hysteria2", tag="vpn", server=server, server_port=port,
            password=str(entry["password"]),
            tls=_build_tls(
                enabled=True,
                server_name=str(entry.get("sni") or server),
                alpn=entry.get("alpn") or "",
                insecure=bool(entry.get("skip-cert-verify")),
            ),
        )
        if entry.get("obfs"):
            node["obfs"] = dict(
                type=str(entry["obfs"]),
                password=str(entry.get("obfs-password") or ""),
            )
        if entry.get("ports"):
            node["server_ports"] = _parse_port_ranges(str(entry["ports"]))
        return dict(name=name, kind="hysteria2", node=node)

    if ptype == "wireguard":
        addrs: list[str] = []
        if entry.get("ip"):
            ip_val = str(entry["ip"])
            addrs.append(ip_val if "/" in ip_val else f"{ip_val}/32")
        if entry.get("ipv6"):
            ip6_val = str(entry["ipv6"])
            addrs.append(ip6_val if "/" in ip6_val else f"{ip6_val}/128")
        peer: dict = dict(
            address=server,
            port=port,
            public_key=str(entry["public-key"]),
            allowed_ips=["0.0.0.0/0", "::/0"],
        )
        if entry.get("pre-shared-key"):
            peer["pre_shared_key"] = str(entry["pre-shared-key"])
        node = dict(
            type="wireguard", tag="vpn",
            address=addrs or ["172.16.0.2/32"],
            private_key=str(entry["private-key"]),
            mtu=int(entry.get("mtu") or 1280),
            peers=[peer],
        )
        return dict(name=name, kind="wireguard", node=node)

    if ptype == "tuic":
        node = dict(
            type="tuic", tag="vpn", server=server, server_port=port,
            uuid=str(entry["uuid"]),
            password=str(entry.get("password") or ""),
            tls=_build_tls(
                enabled=True,
                server_name=str(entry.get("sni") or server),
                alpn=entry.get("alpn") or "",
                insecure=bool(entry.get("skip-cert-verify")),
            ),
        )
        if entry.get("congestion-controller"):
            node["congestion_control"] = str(entry["congestion-controller"])
        if entry.get("udp-relay-mode"):
            node["udp_relay_mode"] = str(entry["udp-relay-mode"])
        return dict(name=name, kind="tuic", node=node)

    raise ValueError(f"Неподдерживаемый тип Clash-узла: {ptype}")


def parse_multi_import(text: str) -> tuple[list[dict], int]:
    """Parse WireGuard/AWG .conf, sing-box JSON, Clash/mihomo YAML, base64 subscription, or proxy links."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("Пустые данные для импорта")

    # 1. WireGuard / AmneziaWG INI config
    if re.search(r"(?im)^\s*\[Interface\]\s*(?:#.*)?$", raw) and re.search(r"(?im)^\s*\[Peer\]\s*(?:#.*)?$", raw):
        node = wireguard(raw)
        is_awg = any(k in node for k in _AWG_KEYS)
        first_line = raw.splitlines()[0].strip()
        name = first_line[1:].strip() if first_line.startswith("#") and len(first_line) > 1 else ("AmneziaWG" if is_awg else "WireGuard")
        return [dict(name=name, kind="awg" if is_awg else "wireguard", node=node)], 0

    # 2. sing-box JSON config
    if raw[0] in ("{", "["):
        data = json.loads(raw)
        items: list = []
        if isinstance(data, dict):
            items.extend(data.get("outbounds") or [])
            items.extend(data.get("endpoints") or [])
        elif isinstance(data, list):
            items = data
        profiles: list[dict] = []
        skipped = 0
        for obj in items:
            if not isinstance(obj, dict):
                skipped += 1
                continue
            otype = str(obj.get("type") or "").strip().lower()
            if otype in ("direct", "block", "dns", "selector", "urltest", ""):
                continue
            if otype not in _SUPPORTED_OUTBOUND_TYPES:
                skipped += 1
                continue
            node = dict(obj)
            orig_tag = str(obj.get("tag") or "").strip()
            node["tag"] = "vpn"
            is_awg = otype == "wireguard" and any(k in node for k in _AWG_KEYS)
            kind = "awg" if is_awg else otype
            fallback_name = node.get("server") or (node.get("peers", [{}])[0].get("address") if node.get("peers") else otype)
            name = orig_tag if orig_tag and orig_tag != "vpn" else str(fallback_name or otype)
            profiles.append(dict(name=name, kind=kind, node=node))
        if not profiles:
            raise ValueError("В sing-box JSON нет поддерживаемых узлов")
        return profiles, skipped

    # 3. Clash / mihomo YAML
    if re.search(r"(?m)^proxies\s*:\s*(?:#.*)?$", raw):
        clash_items = _parse_clash_proxies(raw)
        profiles = []
        skipped = 0
        for item in clash_items:
            try:
                profiles.append(_clash_proxy_to_profile(item))
            except (ValueError, KeyError, TypeError):
                skipped += 1
        if not profiles:
            raise ValueError("В YAML нет поддерживаемых узлов")
        return profiles, skipped

    # 4. Base64 subscription
    if "://" not in raw:
        try:
            decoded = _b64_decode(raw).decode("utf-8")
        except Exception as exc:
            raise ValueError("Не удалось распознать формат импорта") from exc
        if decoded.strip() and decoded.strip() != raw:
            return parse_multi_import(decoded)
        raise ValueError("Не удалось распознать формат импорта")

    # 5. Plain newline-separated proxy links
    profiles = []
    skipped = 0
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            profiles.append(link(s))
        except (ValueError, KeyError, json.JSONDecodeError):
            skipped += 1
    if not profiles:
        raise ValueError("Нет поддерживаемых узлов для импорта")
    return profiles, skipped


def domain_suffixes(text):
    domains = []
    for value in re.split(r"[,;\s]+", text.strip()):
        if not value:
            continue
        url = urlsplit(value if "://" in value else "//" + value)
        host = (url.hostname or "").removeprefix("*.").rstrip(".").lower()
        host = host.encode("idna").decode("ascii")
        if (
            not host
            or len(host) > 253
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))
        ):
            raise ValueError("Проверьте адрес сайта: " + value)
        if host not in domains:
            domains.append(host)
    return domains


ADGUARD_SERVERS = ("94.140.14.14", "94.140.15.15")
YOUTUBE_DOMAINS = (
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "googlevideo.com",
    "ytimg.com",
    "youtubei.googleapis.com",
    "ggpht.com",
)
HYBRID_VPN_DOMAINS = (
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "claude.ai",
    "anthropic.com",
    "gemini.google.com",
    "aistudio.google.com",
    "cursor.com",
    "cursor.sh",
    "netflix.com",
    "nflxvideo.net",
    "nflximg.net",
    "spotify.com",
    "spotifycdn.com",
    "scdn.co",
)


def awg_adguard(raw):
    header = re.search(r"(?im)^\s*\[Interface\][ \t]*$", raw)
    if not header:
        raise ValueError("В конфиге AmneziaWG отсутствует секция Interface")
    start = header.end()
    next_section = re.search(r"(?m)^\s*\[", raw[start:])
    end = start + next_section.start() if next_section else len(raw)
    interface = re.sub(r"(?im)^[ \t]*DNS[ \t]*=.*(?:\r?\n|$)", "", raw[start:end])
    return raw[:start] + "\nDNS = " + ", ".join(ADGUARD_SERVERS) + "\n" + interface.lstrip("\r\n") + raw[end:]


VPN_MIXED_FIREWALL_RULE = "ZapretManager VPN Mixed LAN"


def _validate_mixed_port(port) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Порт mixed-прокси должен быть целым числом от 1024 до 65535.")
    if not (1024 <= port <= 65535):
        raise ValueError(f"Недопустимый порт mixed-прокси: {port}. Ожидается значение 1024–65535.")
    return port


def ensure_vpn_mixed_firewall_rule(port: int) -> tuple[bool, str]:
    """Create (or replace) the Windows Firewall rule allowing TCP ``port`` on local subnet."""
    try:
        valid_port = _validate_mixed_port(port)
    except ValueError as exc:
        return False, str(exc)

    from . import tg_lan

    try:
        # Remove previous rule first so changing port replaces it instead of duplicating.
        tg_lan._run_netsh(
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={VPN_MIXED_FIREWALL_RULE}",
            ]
        )
        rc, out, err = tg_lan._run_netsh(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={VPN_MIXED_FIREWALL_RULE}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                f"localport={valid_port}",
                "remoteip=localsubnet",
                "profile=private,public",
            ]
        )
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания ответа netsh.exe."
    except Exception as exc:
        return False, f"Ошибка запуска netsh.exe: {exc}"

    if rc == 0:
        return True, (
            f"Правило «{VPN_MIXED_FIREWALL_RULE}» добавлено: "
            f"входящий TCP {valid_port} (только локальная подсеть)."
        )
    detail = err or out or f"код {rc}"
    return False, f"Не удалось добавить правило Брандмауэра Windows: {detail}"


def remove_vpn_mixed_firewall_rule() -> tuple[bool, str]:
    """Remove the ``ZapretManager VPN Mixed LAN`` Windows Firewall rule if present."""
    from . import tg_lan

    try:
        rc, out, err = tg_lan._run_netsh(
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={VPN_MIXED_FIREWALL_RULE}",
            ]
        )
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания ответа netsh.exe."
    except Exception as exc:
        return False, f"Ошибка запуска netsh.exe: {exc}"

    combined = f"{out} {err}".strip()
    if rc == 0 or tg_lan._is_rule_not_found_output(combined):
        return True, f"Правило «{VPN_MIXED_FIREWALL_RULE}» удалено (или не существовало)."
    return False, f"Не удалось удалить правило Брандмауэра Windows: {combined or f'код {rc}'}"


def config(
    profile,
    split,
    apps,
    networks,
    sites="",
    site_entries=(),
    candidates=(),
    automatic_sites=None,
    mode="full",
    force_sites="",
    adguard=False,
    force_entries=(),
    split_dns: bool = True,
    adblock: bool = False,
    adblock_lists: tuple[str, ...] = ("adguard",),
    adblock_whitelist: tuple[str, ...] = (),
    kill_switch: bool = False,
    mixed_proxy: bool = False,
    mixed_port: int = 10808,
    mixed_lan: bool = False,
):
    if mixed_proxy:
        mixed_port = _validate_mixed_port(mixed_port)
    wg = profile["kind"] in ("wireguard", "awg")
    rules = []
    domains: list[str] = []
    exact: list[str] = []
    if split:
        domains = domain_suffixes(sites)
        cidrs = values(networks)
        for entry in site_entries:
            if not entry["enabled"]:
                continue
            value = entry["value"]
            try:
                cidrs.append(str(ipaddress.ip_network(value, strict=False)))
            except ValueError:
                (domains if entry["suffix"] else exact).extend(domain_suffixes(value))
        if domains or exact:
            rules.append({"action": "sniff", "timeout": "300ms"})
            if not mixed_proxy:
                rules.append({"protocol": "dns", "action": "hijack-dns"})
        for field, items in (("process_name", values(apps)), ("ip_cidr", cidrs), ("domain_suffix", domains), ("domain", exact)):
            if field == "ip_cidr":
                for cidr in items:
                    ipaddress.ip_network(cidr, strict=False)
            if items:
                rules.append({field: items, "action": "route", "outbound": "direct"})
    smart = mode in ("hybrid", "list") or automatic_sites is not None
    forced = domain_suffixes(force_sites)
    force_exact: list[str] = []
    force_ips: list[str] = []
    for entry in force_entries:
        if not entry["enabled"]:
            continue
        try:
            force_ips.append(str(ipaddress.ip_network(entry["value"], strict=False)))
        except ValueError:
            (forced if entry["suffix"] else force_exact).extend(domain_suffixes(entry["value"]))
    if smart or adguard or forced or force_exact or force_ips or split_dns or adblock:
        rules = [rule for rule in rules if rule["action"] not in ("sniff", "hijack-dns")]
        prefix = [{"action": "sniff", "timeout": "300ms"}]
        if not mixed_proxy:
            prefix.append({"protocol": "dns", "action": "hijack-dns"})
        prefix.append({"ip_is_private": True, "action": "route", "outbound": "direct"})
        rules[:0] = prefix
    if smart:
        rules.append({"domain_suffix": ["ru", "xn--p1ai"], "action": "route", "outbound": "direct"})
    for field, selectors in (("domain_suffix", forced), ("domain", force_exact), ("ip_cidr", force_ips)):
        if selectors:
            rules.append({field: selectors, "action": "route", "outbound": "vpn"})
    if mode == "hybrid":
        rules.extend(
            [
                {
                    "domain_suffix": [*YOUTUBE_DOMAINS, "discord.com", "discord.gg", "discordapp.com", "discordapp.net"],
                    "action": "route",
                    "outbound": "direct",
                },
                {"domain_suffix": list(HYBRID_VPN_DOMAINS), "action": "route", "outbound": "vpn"},
            ]
        )
    failed: set[str] = set()
    if automatic_sites:
        failed = set(automatic_sites)
        if failed.intersection(YOUTUBE_DOMAINS):
            failed.update(YOUTUBE_DOMAINS)
        rules.append({"domain_suffix": sorted(failed), "action": "route", "outbound": "vpn"})

    dns_servers: list[dict] = [dict(type="local", tag="local")]
    if adguard:
        ag_server: dict = {
            "type": "https",
            "tag": "adguard",
            "server": ADGUARD_SERVERS[0],
            "path": "/dns-query",
            "tls": {"enabled": True, "server_name": "dns.adguard-dns.com"},
        }
        if split_dns:
            ag_server["detour"] = "vpn"
        dns_servers.append(ag_server)
    elif split_dns:
        dns_servers.append(
            {
                "type": "https",
                "tag": "vpn-dns",
                "server": "1.1.1.1",
                "path": "/dns-query",
                "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                "detour": "vpn",
            }
        )

    remote_dns_tag = "adguard" if adguard else ("vpn-dns" if split_dns else "local")
    dns_rules: list[dict] = []
    rule_sets: list[dict] = []

    if adblock:
        wl_domains = domain_suffixes(" ".join(adblock_whitelist)) if adblock_whitelist else []
        if wl_domains:
            dns_rules.append({"domain_suffix": wl_domains, "action": "route", "server": remote_dns_tag})
        seen_keys: list[str] = []
        for raw_key in adblock_lists:
            key = str(raw_key).strip().lower()
            if key in ADBLOCK_RULE_SETS and key not in seen_keys:
                seen_keys.append(key)
        rs_tags: list[str] = []
        for key in seen_keys:
            tag = f"adblock-{key}"
            rs_tags.append(tag)
            rule_sets.append(
                {
                    "tag": tag,
                    "type": "remote",
                    "format": "binary",
                    "url": ADBLOCK_RULE_SETS[key],
                    "download_detour": "direct",
                    "update_interval": "24h",
                }
            )
        if rs_tags:
            dns_rules.append({"rule_set": rs_tags, "action": "reject"})

    if split_dns:
        vpn_dns_suffixes: list[str] = []
        for d in (*forced, *(HYBRID_VPN_DOMAINS if mode == "hybrid" else ()), *sorted(failed)):
            if d not in vpn_dns_suffixes:
                vpn_dns_suffixes.append(d)
        if vpn_dns_suffixes:
            dns_rules.append({"domain_suffix": vpn_dns_suffixes, "action": "route", "server": remote_dns_tag})
        if force_exact:
            dns_rules.append({"domain": list(force_exact), "action": "route", "server": remote_dns_tag})

        direct_dns_suffixes: list[str] = []
        direct_sources = list(domains)
        if smart:
            direct_sources.extend(["ru", "xn--p1ai"])
        if mode == "hybrid":
            direct_sources.extend([*YOUTUBE_DOMAINS, "discord.com", "discord.gg", "discordapp.com", "discordapp.net"])
        for d in direct_sources:
            if d not in direct_dns_suffixes:
                direct_dns_suffixes.append(d)
        if direct_dns_suffixes:
            dns_rules.append({"domain_suffix": direct_dns_suffixes, "action": "route", "server": "local"})
        if exact:
            dns_rules.append({"domain": list(exact), "action": "route", "server": "local"})

    dns: dict = dict(reverse_mapping=True, servers=dns_servers)
    if dns_rules:
        dns["rules"] = dns_rules
    if adguard:
        dns["final"] = "adguard"
    elif split_dns:
        dns["final"] = "local" if mode == "list" else "vpn-dns"

    route: dict = dict(
        auto_detect_interface=True,
        rules=rules,
        final="direct" if mode == "list" or (mode == "full" and automatic_sites is not None) else "vpn",
        default_domain_resolver="local",
    )
    if rule_sets:
        route["rule_set"] = rule_sets

    if mixed_proxy:
        inbound: dict = {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "0.0.0.0" if mixed_lan else "127.0.0.1",
            "listen_port": int(mixed_port),
            "set_system_proxy": False,
        }
    else:
        inbound = dict(
            type="tun",
            tag="tun-in",
            interface_name="ZapretManager",
            address=["172.29.252.1/30", "fd76:3831::1/126"],
            auto_route=True,
        )
        if kill_switch:
            inbound["strict_route"] = True

    cfg = dict(
        inbounds=[inbound],
        outbounds=[dict(type="direct", tag="direct")],
        route=route,
        dns=dns,
    )
    if wg:
        if not any(ipaddress.ip_interface(address).version == 6 for address in profile["node"]["address"]):
            cfg["dns"]["strategy"] = "ipv4_only"
            if not mixed_proxy and not any(rule["action"] == "hijack-dns" for rule in rules):
                rules.insert(0, {"protocol": "dns", "action": "hijack-dns"})
        if not mixed_proxy:
            cfg["inbounds"][0]["mtu"] = profile["node"].get("mtu", 1280)
        cfg["endpoints"] = [profile["node"]]
    elif len(candidates) > 1:
        nodes = [{**candidate["node"], "tag": f"candidate-{i}"} for i, candidate in enumerate(candidates)]
        cfg["outbounds"].extend(nodes)
        cfg["outbounds"].append(
            {
                "type": "urltest",
                "tag": "vpn",
                "outbounds": [node["tag"] for node in nodes],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m",
                "tolerance": 50,
            }
        )
    else:
        cfg["outbounds"].append(profile["node"])
    return cfg


def check_openvpn(raw):
    """Allow common data-only OpenVPN profiles and inline certificate blocks."""
    options = set(
        """client dev dev-type proto remote port rport lport nobind persist-key
        persist-tun resolv-retry remote-random remote-random-hostname connect-retry
        connect-timeout connect-retry-max server-poll-timeout auth auth-nocache
        auth-user-pass cipher data-ciphers data-ciphers-fallback tls-client
        tls-version-min tls-version-max tls-cipher tls-ciphersuites remote-cert-tls
        verify-x509-name peer-fingerprint remote-cert-ku remote-cert-eku key-direction
        ca cert key pkcs12 tls-auth tls-crypt tls-crypt-v2 auth-retry
        compress comp-lzo allow-compression verb mute ping ping-restart keepalive
        reneg-sec sndbuf rcvbuf tun-mtu mssfix explicit-exit-notify float fast-io
        route route-ipv6 route-nopull route-metric route-delay redirect-gateway
        pull pull-filter dhcp-option block-outside-dns register-dns windows-driver
        inactive link-mtu mute-replay-warnings hand-window ignore-unknown-option max-routes push-peer-info ncp-ciphers topology setenv""".split()
    )
    blocks = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "auth-user-pass"}
    inside = ""
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if inside:
            if stripped.lower() == f"</{inside}>":
                inside = ""
            continue
        if stripped.startswith("<") and stripped.endswith(">") and stripped[1:-1].lower() in blocks:
            inside = stripped[1:-1].lower()
            continue
        stripped = re.split(r"\s+[;#]", stripped, maxsplit=1)[0]
        option = stripped.split()[0].lower()
        if option not in options or (
            option == "setenv"
            and stripped.split()[1:] != ["opt", "block-outside-dns"]
            and not re.fullmatch(r"UV_[A-Za-z0-9_]+", (stripped.split() + [""])[1])
        ):
            raise ValueError(f"Директива OpenVPN не поддерживается: {option}")
    if inside:
        raise ValueError("Незакрытый блок OpenVPN")
