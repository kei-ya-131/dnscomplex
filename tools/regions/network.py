"""Linux-only per-route tunnels and transparent listeners, separate from the AI/CN units."""

import ipaddress
import json
import os
import re
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

sys.path[:0] = ["/opt/dnscomplex-purevpn-selector", "/usr/local/lib/dnscomplex-xray"]
RUN = Path("/run/dnscomplex-regions")
BASE = Path("/var/lib/dnscomplex-regions")
PERSIST = Path("/etc/nftables.d/regions.nft")
SOCKET = RUN / "control"
PORT = 19053


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data.encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def call(*args, check=True, timeout=10, data=None):
    return sp.run(
        list(map(str, args)),
        input=data,
        text=True,
        capture_output=True,
        check=check,
        timeout=timeout,
    ).stdout


def vici(cmd, fields):
    from purevpn_apply import vici_fields

    msg = bytes([0, len(cmd)]) + cmd.encode() + b"".join(vici_fields(fields))
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(6)
        sock.connect("/run/charon.vici")
        sock.sendall(struct.pack("!I", len(msg)) + msg)
        with sock.makefile("rb") as f:
            (size,) = struct.unpack("!I", f.read(4))
            if size > 65536 or not f.read(size).startswith(b"\1\3\7success\0\3yes"):
                raise RuntimeError("VICI rejected operation")


def number(key):
    return 0 if key == "default" else int(key[1:])


def connection(key, p):
    from purevpn_select import load_config

    if p["pure"]:
        cfg = load_config()
        user, password = cfg["AI_IPSEC_USERNAME"], cfg["AI_IPSEC_PASSWORD"]
    else:
        user, password = p["user"], p["password"]
    # Don't let charon select sing-box's TUN address for the IKE underlay.
    peer = socket.getaddrinfo(p["host"], 500, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    route = json.loads(call("ip", "-j", "-4", "route", "get", peer))[0]
    ident = "dc-" + key
    n = str(6000 + number(key))
    return {"id": ident, "type": "EAP", "data": password, "owners": [user]}, {
        ident: {
            "version": "2",
            "local_addrs": [str(ipaddress.IPv4Address(route["prefsrc"]))],
            "remote_addrs": [peer],
            "vips": ["0.0.0.0"],
            "unique": "never",
            "proposals": ["aes256-sha256-modp2048", "aes128-sha256-modp2048"],
            "dpd_delay": "20s",
            "local": {"auth": "eap-mschapv2", "eap_id": user},
            "remote": {"auth": "pubkey", "id": p["remote"]},
            "children": {
                ident: {
                    "local_ts": ["0.0.0.0/0"],
                    "remote_ts": ["0.0.0.0/0"],
                    "if_id_in": n,
                    "if_id_out": n,
                    "esp_proposals": ["aes256-sha256", "aes128-sha256"],
                    "dpd_action": "clear",
                }
            },
        }
    }


def tunnel(key, p):
    name = "dc-" + key
    n = 6000 + number(key)
    if not Path("/sys/class/net", name).exists():
        call("ip", "link", "add", name, "type", "xfrm", "if_id", n)
    call("ip", "link", "set", name, "mtu", 1380, "up")
    rules = call("ip", "-4", "rule")
    for pref, tail in [
        (14000 + 2 * number(key), ["lookup", n]),
        (14001 + 2 * number(key), ["unreachable"]),
    ]:
        existing = next(
            (l for l in rules.splitlines() if l.startswith(str(pref) + ":")), None
        )
        if existing is None:
            call("ip", "-4", "rule", "add", "pref", pref, "oif", name, *tail)
        elif (
            "oif " + name + " " not in existing
            or " ".join(map(str, tail)) not in existing
        ):
            raise RuntimeError("routing priority occupied")
    secret, conn = connection(key, p)
    if not p["pure"]:
        vici("load-shared", secret)
    vici("load-conn", conn)
    call(
        "swanctl",
        "--initiate",
        "--child",
        name,
        "--timeout",
        "12",
        timeout=16,
        check=False,
    )


def vip(key):
    name = "dc-" + key
    info = call("swanctl", "--list-sas", "--ike", name, timeout=4)
    for section in re.split(r"(?m)(?=^\S+: #)", info):
        if (
            not section.startswith(name + ":")
            or "ESTABLISHED" not in section
            or "INSTALLED" not in section
        ):
            continue
        found = re.search(r"(?m)^\s+local .*?\[((?:\d{1,3}\.){3}\d{1,3})\]", section)
        if found:
            return str(ipaddress.IPv4Address(found[1]))


def remove_tunnel(key):
    name = "dc-" + key
    for op in ("unload-conn", "unload-shared"):
        try:
            vici(op, {"name" if op == "unload-conn" else "id": name})
        except (RuntimeError, OSError):
            pass
    call("swanctl", "--terminate", "--ike", name, "--timeout", "4", check=False)
    for pref in (14000 + 2 * number(key), 14001 + 2 * number(key)):
        call("ip", "-4", "rule", "del", "pref", pref, "oif", name, check=False)
    call("ip", "link", "del", name, check=False)


def proxy(key, p):
    n = number(key)
    xr = None
    if p["mode"] == "xray":
        import render

        outbound = render.parse_uri(p["uri"], "node")
        xr = {
            "log": {"loglevel": "error"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": 24000 + n,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": True},
                }
            ],
            "outbounds": [outbound],
        }
        out = {"type": "socks", "server": "127.0.0.1", "server_port": 24000 + n}
    elif p["mode"] == "socks":
        address = socket.getaddrinfo(
            p["host"], p["port"], socket.AF_INET, socket.SOCK_STREAM
        )[0][4][0]
        out = {"type": "socks", "server": address, "server_port": p["port"]}
        if p["user"]:
            out.update(username=p["user"], password=p["password"])
    else:
        out = {"type": "direct"}
        if key != "default":
            out["bind_interface"] = "dc-" + key
    # SO_MARK is private until the NAT exemption, then use sing-box's documented
    # bypass mark. ct mark 0x2024 on LAN is required by its existing prerouting chain.
    out["routing_mark"] = 0x4D03
    if xr:
        outbound.setdefault("streamSettings", {}).setdefault("sockopt", {})[
            "mark"
        ] = 0x4D03
    out["tag"] = "only"
    config = {
        "log": {"level": "error"},
        "inbounds": [
            {
                "type": "redirect",
                "tag": "tcp",
                "listen": "0.0.0.0",
                "listen_port": 20000 + n,
            },
            {
                "type": "tproxy",
                "tag": "udp",
                "listen": "0.0.0.0",
                "listen_port": 21000 + n,
                "network": "udp",
            },
            {
                "type": "socks",
                "tag": "check",
                "listen": "127.0.0.1",
                "listen_port": 22000 + n,
            },
        ],
        "outbounds": [out],
        "route": {"final": "only"},
    }
    return xr, config


def program(key, p, check_only=False):
    processes = []
    try:
        for name, doc in zip(("xray", "sing-box"), proxy(key, p)):
            if not doc:
                continue
            path = RUN / (key + "-" + name + ".json")
            atomic(path, json.dumps(doc))
            args = (
                ["/usr/local/bin/xray", "run", "-c", path]
                if name == "xray"
                else ["/usr/bin/sing-box", "run", "-c", path]
            )
            if check_only:
                if name == "xray":
                    args.insert(2, "-test")
                else:
                    args[1] = "check"
                call(*args)
            else:
                processes.append(sp.Popen(args, stdout=sp.DEVNULL, stderr=sp.DEVNULL))
        return processes
    except Exception:
        stop(processes)
        raise


def stop(children):
    for proc in children:
        proc.terminate()
    for proc in children:
        try:
            proc.wait(3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def measure(key):
    started = time.monotonic()
    data = call(
        "curl",
        "-q",
        "-4",
        "-fsS",
        "--max-time",
        "8",
        "--max-filesize",
        "16384",
        "--socks5",
        "127.0.0.1:" + str(22000 + number(key)),
        "https://www.cloudflare.com/cdn-cgi/trace",
    )
    values = dict(l.split("=", 1) for l in data.splitlines() if "=" in l)
    return dict(
        ip=str(ipaddress.IPv4Address(values["ip"])),
        country=values.get("loc", "?"),
        ms=round((time.monotonic() - started) * 1000),
        at=int(time.time()),
    )


def firewall(lan, owners, ready):
    # Dedicated table. NAT only for TCP, TPROXY preserves UDP destination.
    lines = [
        "table inet dc_regions",
        "delete table inet dc_regions",
        "table inet dc_regions {",
    ]
    groups = {}
    for ip, keys in owners.items():
        key = keys[0] if len(keys) == 1 and keys[0] in ready else "blocked"
        groups.setdefault(key, []).append(str(ipaddress.IPv4Address(ip)))
    for key, ips in groups.items():
        lines.append(
            " set "
            + key
            + " { type ipv4_addr; elements = { "
            + ", ".join(ips)
            + " }; }"
        )
    lines += [
        " chain pre { type filter hook prerouting priority -115; policy accept;",
        '  iifname != "' + lan + '" return',
        "  fib daddr type local return",
    ]
    for key in groups:
        cond = "  ip daddr @" + key
        if key == "blocked":
            lines.append(cond + " counter drop")
        else:
            lines += [
                cond + " meta l4proto != { tcp, udp } drop",
                cond + " meta l4proto tcp ct mark set 0x2024",
                cond
                + " meta l4proto udp ct mark set 0x2024 meta mark set 0x4d01 tproxy ip to 127.0.0.1:"
                + str(21000 + number(key))
                + " counter accept",
                cond + " meta l4proto udp drop",
            ]
    lines += [
        " }",
        " chain inbound_tcp { type nat hook prerouting priority -105; policy accept;",
        '  iifname != "' + lan + '" return',
    ]
    for key in groups:
        if key != "blocked":
            lines.append(
                "  ip daddr @"
                + key
                + " meta l4proto tcp counter redirect to :"
                + str(20000 + number(key))
            )
    lines += [
        " }",
        " chain output { type nat hook output priority -155; policy accept;",
        "  ip daddr 127.0.0.1 tcp dport 1053 meta mark != 0x4d02 redirect to :19053",
        "  meta mark { 0x4d03, 0x2024 } return",
    ]
    for key in groups:
        if key != "blocked":
            lines.append(
                "  ip daddr @"
                + key
                + " meta l4proto tcp counter redirect to :"
                + str(20000 + number(key))
            )
    lines += [
        " }",
        " chain protect { type filter hook output priority -156; policy accept;",
        "  udp dport { 500, 4500 } return",
        "  meta mark { 0x4d03, 0x2024 } return",
    ]
    for key in groups:
        lines.append(
            "  ip daddr @"
            + key
            + (" drop" if key == "blocked" else " meta l4proto != tcp drop")
        )
    lines += [
        " }",
        " chain bypass { type route hook output priority -151; policy accept; meta mark 0x4d03 meta mark set 0x2024; }",
        " chain forward { type filter hook forward priority -5; policy accept;",
    ]
    for key in groups:
        lines.append('  iifname "' + lan + '" ip daddr @' + key + " counter drop")
    lines += [
        " }",
        " chain input { type filter hook input priority -5; policy accept;",
        "  ct status dnat return",
        '  iifname != "lo" tcp dport 20000-20999 ct state new drop',
        '  iifname != "lo" udp dport 21000-21999 ct state new meta mark != 0x4d01 drop',
        " }",
        "}",
    ]
    return "\n".join(lines) + "\n"
