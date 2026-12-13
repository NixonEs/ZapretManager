import base64
import configparser
import ipaddress
import json
import re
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


def values(s):
    return [v.strip() for v in s.split(",") if v.strip()]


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


def link(raw):
    uri = urlsplit(raw)
    q = {k: v[-1] for k, v in parse_qs(uri.query).items()}
    item = dict(tag="vpn", server=uri.hostname, server_port=uri.port or 443)
    if not uri.hostname or (not uri.username and uri.scheme != "hysteria"):
        raise ValueError("Ссылка без сервера или учётных данных")
    if uri.scheme == "vless":
        item.update(type="vless", uuid=unquote(uri.username))
        if q.get("flow"):
            item["flow"] = q["flow"]
        transport = q.get("type", "tcp")
        if transport == "ws":
            item["transport"] = dict(
                type="ws",
                path=q.get("path", "/"),
                headers={"Host": q.get("host", uri.hostname)},
            )
        elif transport == "grpc":
            item["transport"] = dict(type="grpc", service_name=q.get("serviceName", ""))
        elif transport not in ("tcp", "raw"):
            raise ValueError("Неподдерживаемый транспорт " + transport)
        if q.get("security") in ("tls", "reality"):
            tls = dict(enabled=True, server_name=q.get("sni", uri.hostname))
            if q.get("fp") or q["security"] == "reality":
                tls["utls"] = dict(enabled=True, fingerprint=q.get("fp", "chrome"))
            if q["security"] == "reality":
                tls["reality"] = dict(enabled=True, public_key=q["pbk"], short_id=q.get("sid", ""))
            if q.get("alpn"):
                tls["alpn"] = values(q["alpn"])
            item["tls"] = tls
    elif uri.scheme in ("hysteria", "hysteria2", "hy2"):
        item.update(
            type="hysteria" if uri.scheme == "hysteria" else "hysteria2",
            tls=dict(enabled=True, server_name=q.get("sni", uri.hostname)),
        )
        if uri.scheme == "hysteria":
            item.update(
                auth_str=q.get("auth", unquote(uri.username or "")),
                up_mbps=int(q.get("upmbps", 10)),
                down_mbps=int(q.get("downmbps", 50)),
            )
        else:
            item["password"] = unquote(uri.netloc.rsplit("@", 1)[0])
            if q.get("obfs"):
                item["obfs"] = dict(type=q["obfs"], password=q.get("obfs-password", ""))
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
):
    wg = profile["kind"] in ("wireguard", "awg")
    rules = []
    if split:
        domains = domain_suffixes(sites)
        exact = []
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
            rules.extend([{"action": "sniff", "timeout": "300ms"}, {"protocol": "dns", "action": "hijack-dns"}])
        for field, items in (("process_name", values(apps)), ("ip_cidr", cidrs), ("domain_suffix", domains), ("domain", exact)):
            if field == "ip_cidr":
                for cidr in items:
                    ipaddress.ip_network(cidr, strict=False)
            if items:
                rules.append({field: items, "action": "route", "outbound": "direct"})
    smart = mode in ("hybrid", "list") or automatic_sites is not None
    forced = domain_suffixes(force_sites)
    force_exact = []
    force_ips = []
    for entry in force_entries:
        if not entry["enabled"]:
            continue
        try:
            force_ips.append(str(ipaddress.ip_network(entry["value"], strict=False)))
        except ValueError:
            (forced if entry["suffix"] else force_exact).extend(domain_suffixes(entry["value"]))
    if smart or adguard or forced or force_exact or force_ips:
        rules = [rule for rule in rules if rule["action"] not in ("sniff", "hijack-dns")]
        rules[:0] = [
            {"action": "sniff", "timeout": "300ms"},
            {"protocol": "dns", "action": "hijack-dns"},
            {"ip_is_private": True, "action": "route", "outbound": "direct"},
        ]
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
    if automatic_sites:
        failed = set(automatic_sites)
        if failed.intersection(YOUTUBE_DOMAINS):
            failed.update(YOUTUBE_DOMAINS)
        rules.append({"domain_suffix": sorted(failed), "action": "route", "outbound": "vpn"})
    dns = dict(reverse_mapping=True, servers=[dict(type="local", tag="local")])
    if adguard:
        dns["servers"].append(
            {
                "type": "https",
                "tag": "adguard",
                "server": ADGUARD_SERVERS[0],
                "path": "/dns-query",
                "tls": {"enabled": True, "server_name": "dns.adguard-dns.com"},
            }
        )
        dns["final"] = "adguard"
    cfg = dict(
        inbounds=[
            dict(
                type="tun",
                tag="tun-in",
                interface_name="ZapretManager",
                address=["172.29.252.1/30", "fd76:3831::1/126"],
                auto_route=True,
            )
        ],
        outbounds=[dict(type="direct", tag="direct")],
        route=dict(
            auto_detect_interface=True,
            rules=rules,
            final="direct" if mode == "list" or (mode == "full" and automatic_sites is not None) else "vpn",
            default_domain_resolver="local",
        ),
        dns=dns,
    )
    if wg:
        if not any(ipaddress.ip_interface(address).version == 6 for address in profile["node"]["address"]):
            cfg["dns"]["strategy"] = "ipv4_only"
            if not any(rule["action"] == "hijack-dns" for rule in rules):
                rules.insert(0, {"protocol": "dns", "action": "hijack-dns"})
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
