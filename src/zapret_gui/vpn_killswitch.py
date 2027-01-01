"""Windows Firewall VPN Kill Switch managed strictly via netsh.exe."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import sys

RULE_PREFIX = "ZapretManager_KillSwitch_"
_RULE_LOOPBACK = RULE_PREFIX + "AllowLoopback"
_RULE_LAN = RULE_PREFIX + "AllowLAN"
_RULE_DHCP = RULE_PREFIX + "AllowDHCP"
_RULE_BLOCK_LAN = RULE_PREFIX + "BlockOutboundPublic_LAN"
_RULE_BLOCK_WIFI = RULE_PREFIX + "BlockOutboundPublic_Wireless"
_RULE_BLOCK_LAN_V6 = RULE_PREFIX + "BlockOutboundPublic_LAN_v6"
_RULE_BLOCK_WIFI_V6 = RULE_PREFIX + "BlockOutboundPublic_Wireless_v6"
_RULE_SERVER_PREFIX = RULE_PREFIX + "AllowServer_"
_MAX_TRACKED_SERVERS = 64

_STATIC_RULES = (
    _RULE_LOOPBACK,
    _RULE_LAN,
    _RULE_DHCP,
    _RULE_BLOCK_LAN,
    _RULE_BLOCK_WIFI,
    _RULE_BLOCK_LAN_V6,
    _RULE_BLOCK_WIFI_V6,
)

_LAN_CIDRS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
_TUN_IFACE_RE = re.compile(r"^[A-Za-z0-9_-]{1,48}$")
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

_IPV4_ALWAYS_ALLOW = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("255.255.255.255/32"),
)
_IPV6_ALWAYS_ALLOW = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

_known_server_rules: set[str] = set()


def _validate_tun_interface(tun_interface: str) -> str:
    if not isinstance(tun_interface, str) or not _TUN_IFACE_RE.fullmatch(tun_interface):
        raise ValueError(f"Недопустимое имя TUN-интерфейса: {tun_interface!r}")
    return tun_interface


def _validate_ip_or_cidr(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Недопустимый IP/CIDR: {value!r}")
    return ipaddress.ip_network(value.strip(), strict=False)


def _subtract_networks(base: list, excludes: list) -> list:
    remaining = list(base)
    for ex in excludes:
        next_rem = []
        for net in remaining:
            if net.version != ex.version or not net.overlaps(ex):
                next_rem.append(net)
            elif ex.supernet_of(net) or net == ex:
                continue
            else:
                next_rem.extend(net.address_exclude(ex))
        remaining = next_rem
    return list(ipaddress.collapse_addresses(remaining))


def _compute_blocked_cidrs_v4(server_nets: list) -> str:
    v4_ex = list(_IPV4_ALWAYS_ALLOW) + [n for n in server_nets if n.version == 4]
    v4_block = _subtract_networks([ipaddress.IPv4Network("0.0.0.0/0")], v4_ex)
    return ",".join(str(n) for n in v4_block)


def _compute_blocked_cidrs_v6(server_nets: list) -> str:
    v6_ex = [n for n in server_nets if n.version == 6]
    v6_block = _subtract_networks([ipaddress.IPv6Network("2000::/3")], v6_ex)
    return ",".join(str(n) for n in v6_block)


def _compute_blocked_cidrs(server_nets: list) -> str:
    parts = [p for p in (_compute_blocked_cidrs_v4(server_nets), _compute_blocked_cidrs_v6(server_nets)) if p]
    return ",".join(parts)


def _run_netsh(args: list[str]) -> subprocess.CompletedProcess:
    from . import backend as bk
    from . import tg_lan

    cmd = [bk._system_exe("netsh.exe"), "advfirewall", "firewall", *args]
    kwargs: dict = dict(capture_output=True, check=False)
    if _CREATE_NO_WINDOW:
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    proc = subprocess.run(cmd, **kwargs)
    return subprocess.CompletedProcess(
        proc.args,
        proc.returncode,
        stdout=tg_lan._decode_console_output(proc.stdout),
        stderr=tg_lan._decode_console_output(proc.stderr),
    )


def _is_elevation_error(proc: subprocess.CompletedProcess) -> bool:
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).lower()
    markers = (
        "requires elevation",
        "access is denied",
        "run as administrator",
        "требуется повышение",
        "отказано в доступе",
        "запуск от имени администратора",
        "повышенных прав",
    )
    return proc.returncode == 740 or any(m in combined for m in markers)


def _delete_rule(name: str) -> subprocess.CompletedProcess:
    return _run_netsh(["delete", "rule", f"name={name}"])


def disable_killswitch(full_sweep: bool = True) -> tuple[bool, str]:
    """Idempotently remove ZapretManager_KillSwitch_* firewall rules."""
    names = list(_STATIC_RULES) + sorted(_known_server_rules)
    if full_sweep:
        for i in range(_MAX_TRACKED_SERVERS):
            rn = f"{_RULE_SERVER_PREFIX}{i}"
            if rn not in names:
                names.append(rn)
    for name in names:
        proc = _delete_rule(name)
        if proc.returncode != 0 and _is_elevation_error(proc):
            return False, "Для отключения Kill Switch требуются права администратора"
    _known_server_rules.clear()
    return True, "Kill Switch отключён"


def is_killswitch_active() -> bool:
    """Return True if Kill Switch outbound block rule exists in Windows Firewall."""
    for rule_name in (_RULE_BLOCK_LAN, _RULE_BLOCK_WIFI, _RULE_BLOCK_LAN_V6, _RULE_BLOCK_WIFI_V6):
        proc = _run_netsh(["show", "rule", f"name={rule_name}"])
        if proc.returncode == 0:
            return True
    return False


def enable_killswitch(
    vpn_server_ips: list[str],
    tun_interface: str = "ZapretManager",
) -> tuple[bool, str]:
    """Enable Windows Firewall Kill Switch allowing only loopback, LAN, DHCP, and VPN server IPs."""
    try:
        iface = _validate_tun_interface(tun_interface)
        server_nets = []
        seen: set[str] = set()
        for raw_ip in vpn_server_ips:
            net = _validate_ip_or_cidr(raw_ip)
            ns = str(net)
            if ns not in seen:
                seen.add(ns)
                server_nets.append(net)
    except ValueError as exc:
        return False, str(exc)

    if not server_nets:
        return (
            False,
            "Не удалось определить IP VPN-сервера для Kill Switch — блокировка отменена, "
            "чтобы не потерять доступ в сеть.",
        )

    ok_del, del_msg = disable_killswitch(full_sweep=False)
    if not ok_del:
        return False, del_msg

    desc = f"ZapretManager KillSwitch (TUN={iface})"
    rules_to_add: list[list[str]] = [
        [
            "add", "rule", f"name={_RULE_LOOPBACK}",
            "dir=out", "action=allow", "remoteip=127.0.0.0/8",
            "profile=any", f"description={desc}",
        ],
        [
            "add", "rule", f"name={_RULE_LAN}",
            "dir=out", "action=allow", f"remoteip={_LAN_CIDRS}",
            "profile=any", f"description={desc}",
        ],
        [
            "add", "rule", f"name={_RULE_DHCP}",
            "dir=out", "action=allow", "protocol=udp",
            "localport=67-68", "remoteport=67-68",
            "profile=any", f"description={desc}",
        ],
    ]

    new_server_rules: set[str] = set()
    for idx, net in enumerate(server_nets):
        rname = f"{_RULE_SERVER_PREFIX}{idx}"
        new_server_rules.add(rname)
        rules_to_add.append(
            [
                "add", "rule", f"name={rname}",
                "dir=out", "action=allow", f"remoteip={net}",
                "profile=any", f"description={desc}",
            ]
        )

    v4_blocked = _compute_blocked_cidrs_v4(server_nets)
    if v4_blocked:
        for rname, itype in ((_RULE_BLOCK_LAN, "lan"), (_RULE_BLOCK_WIFI, "wireless")):
            rules_to_add.append(
                [
                    "add", "rule", f"name={rname}",
                    "dir=out", "action=block", f"interfacetype={itype}",
                    f"remoteip={v4_blocked}",
                    "profile=any", f"description={desc}",
                ]
            )

    v6_blocked = _compute_blocked_cidrs_v6(server_nets)
    if v6_blocked:
        for rname, itype in ((_RULE_BLOCK_LAN_V6, "lan"), (_RULE_BLOCK_WIFI_V6, "wireless")):
            rules_to_add.append(
                [
                    "add", "rule", f"name={rname}",
                    "dir=out", "action=block", f"interfacetype={itype}",
                    f"remoteip={v6_blocked}",
                    "profile=any", f"description={desc}",
                ]
            )

    for args in rules_to_add:
        proc = _run_netsh(args)
        if proc.returncode != 0:
            _known_server_rules.update(new_server_rules)
            if _is_elevation_error(proc):
                return False, "Для включения Kill Switch требуются права администратора"
            err = (proc.stderr or proc.stdout or "").strip()
            disable_killswitch()
            return False, f"Ошибка настройки Kill Switch: {err or f'код {proc.returncode}'}"

    _known_server_rules.update(new_server_rules)
    return True, f"Kill Switch включён (разрешено серверов: {len(server_nets)})"
