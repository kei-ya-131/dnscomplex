#!/usr/bin/env python3
"""Keep DNS and explicitly selected HTTPS flows reachable through RouterOS."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import secrets
import socket
import socketserver
import struct
import threading
import time

PRIMARY_BUDGET = 0.55
QUERY_BUDGET = 1.15
CLIENT_IDLE = 3.0


def read_wire(sock, length, deadline):
    result = bytearray()
    while len(result) < length:
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        part = sock.recv(length - len(result))
        if not part:
            raise EOFError
        result.extend(part)
        if time.monotonic() >= deadline:
            raise TimeoutError
    return bytes(result)


def frame(message):
    return struct.pack("!H", len(message)) + message


def exchange(query, address, tcp, deadline):
    socktype = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, socktype) as upstream:
        upstream.settimeout(max(0.001, deadline - time.monotonic()))
        upstream.connect(address)
        upstream.settimeout(max(0.001, deadline - time.monotonic()))
        upstream.sendall(frame(query) if tcp else query)
        while time.monotonic() < deadline:
            if tcp:
                size, = struct.unpack("!H", read_wire(upstream, 2, deadline))
                answer = read_wire(upstream, size, deadline)
            else:
                upstream.settimeout(max(0.001, deadline - time.monotonic()))
                answer = upstream.recv(65535)
            if (
                time.monotonic() < deadline and len(answer) >= 12
                and answer[:2] == query[:2]
                and answer[2] & 0xF8 == 0x80
            ):
                return answer
    raise TimeoutError


def resolve(query, tcp, primary, fallback, primary_budget=PRIMARY_BUDGET):
    if len(query) < 12 or query[2] & 0xF8 or query[4:6] != b"\x00\x01":
        return None
    deadline = time.monotonic() + QUERY_BUDGET
    source_id = query[:2]
    for address, limit in ((primary, deadline - (QUERY_BUDGET - primary_budget)), (fallback, deadline)):
        if time.monotonic() >= limit:
            continue
        upstream_query = secrets.token_bytes(2) + query[2:]
        try:
            answer = exchange(upstream_query, address, tcp, limit)
        except (OSError, EOFError):
            continue
        return source_id + answer[2:]
    # Report failure after both upstreams exhaust the same query deadline.
    return source_id + b"\x81\x82" + b"\x00" * 8


class ScopedServer(socketserver.ThreadingMixIn):
    daemon_threads = True

    def __init__(self, address, handler, *, floating=False):
        super().__init__(address, handler, bind_and_activate=not floating)
        if floating:
            try:
                self.socket.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_FREEBIND", 15), 1)
                self.server_bind()
                self.server_activate()
            except BaseException:
                self.server_close()
                raise

    def verify_request(self, request, client_address):
        return client_address[0] == self.allowed_peer

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def answer(self, query, tcp):
        return resolve(query, tcp, self.primary, self.fallback, self.primary_budget)


class UM(ScopedServer, socketserver.UDPServer):
    max_packet_size = 65535


class TM(ScopedServer, socketserver.TCPServer):
    allow_reuse_address = True


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, transport = self.request
        answer = self.server.answer(query, False)
        if answer is not None:
            transport.sendto(answer, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while True:
                deadline = time.monotonic() + CLIENT_IDLE
                size, = struct.unpack("!H", read_wire(self.request, 2, deadline))
                query = read_wire(self.request, size, deadline)
                answer = self.server.answer(query, True)
                if answer is None:
                    return
                self.request.settimeout(CLIENT_IDLE)
                self.request.sendall(frame(answer))
        except (EOFError, OSError):
            pass


class HTTPSHandler(socketserver.BaseRequestHandler):
    """Select a TCP upstream before forwarding any bytes from the client."""

    def connect_upstream(self):
        deadline = time.monotonic() + 0.66
        for _ in range(3):
            budget = min(0.22, deadline - time.monotonic())
            if budget <= 0:
                break
            try:
                return socket.create_connection(
                    self.server.destination, budget, (self.server.primary_source, 0)
                )
            except OSError:
                continue
        return socket.create_connection(
            self.server.destination, 0.55, (self.server.backup_source, 0)
        )

    def handle(self):
        try:
            with self.connect_upstream() as upstream:
                upstream.settimeout(30)
                self.request.settimeout(30)
                peers = {self.request: upstream, upstream: self.request}
                while peers:
                    ready, _, _ = select.select(list(peers), [], [], 30)
                    if not ready:
                        return
                    for incoming in ready:
                        outgoing = peers[incoming]
                        data = incoming.recv(32768)
                        if data:
                            outgoing.sendall(data)
                        else:
                            del peers[incoming]
                            outgoing.shutdown(socket.SHUT_WR)
        except OSError:
            # Once bytes are forwarded, never retry the TLS connection on another path.
            return


def ipv4(value):
    return str(ipaddress.IPv4Address(value))


def endpoint(value):
    try:
        address, port = value.rsplit(":", 1)
        port = int(port)
        if not 0 < port < 65536:
            raise ValueError
        return ipv4(address), port
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected IPv4:port") from exc


class HealthHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(0.5)
        try:
            with self.request.makefile("rb") as reader:
                request = reader.readline(256)
            if request.startswith(b"GET /healthz HTTP/"):
                self.request.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        except OSError:
            pass


def bounded_int(lo, hi):
    def convert(value):
        number = int(value)
        if not lo <= number <= hi:
            raise argparse.ArgumentTypeError(f"expected an integer from {lo} to {hi}")
        return number
    return convert


def https_destination(value):
    address, port = endpoint(value)
    ip = ipaddress.IPv4Address(address)
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
        raise argparse.ArgumentTypeError("HTTPS requires a dedicated unicast IPv4 destination")
    if port < 1024:
        raise argparse.ArgumentTypeError("HTTPS listener port must be at least 1024")
    return address, port


def configure_https(parser):
    parser.add_argument("--https", type=https_destination, action="append", default=[],
                        metavar="DESTINATION:LISTENER_PORT")
    parser.add_argument("--https-primary-source", type=ipv4)
    parser.add_argument("--https-backup-source", type=ipv4)


def check_https(args, ingress):
    options = (args.https_primary_source, args.https_backup_source)
    if not args.https:
        if any(options):
            raise ValueError("HTTPS source addresses require at least one --https destination")
        return
    if not all(options) or options[0] == options[1]:
        raise ValueError("HTTPS requires two distinct source addresses")
    if any(ipaddress.IPv4Address(address).is_unspecified or
           ipaddress.IPv4Address(address).is_multicast for address in options):
        raise ValueError("HTTPS sources must be explicit unicast IPv4 addresses")
    destinations, ports = zip(*args.https)
    if len(set(destinations)) != len(destinations) or len(set(ports)) != len(ports):
        raise ValueError("each HTTPS destination and listener port must be unique")
    if set(ports) & {ingress[1], args.health_port}:
        raise ValueError("HTTPS overlaps a DNS or health port")
    if set(destinations) & {ingress[0], *options}:
        raise ValueError("HTTPS destinations must be separate from the relay addresses")


def configure_serve(parser):
    parser.add_argument("--listen", type=endpoint, required=True)
    parser.add_argument("--allow-peer", type=ipv4, required=True)
    parser.add_argument("--primary", type=endpoint, required=True)
    parser.add_argument("--fallback", type=endpoint, required=True)
    parser.add_argument("--primary-timeout-ms", type=bounded_int(100, 950),
                        help="defaults to 550, or 350 for a floating listener")
    parser.add_argument("--health-port", type=bounded_int(1024, 65535))
    parser.add_argument("--floating-listen", action="store_true",
                        help="bind a Linux DNS virtual IPv4 address before it is assigned")
    configure_https(parser)


def checked_endpoints(args):
    check_https(args, args.listen)
    if args.floating_listen and (sys.platform != "linux" or args.https):
        raise ValueError("a floating listener requires a Linux DNS-only relay")
    if args.floating_listen and args.primary_timeout_ms > 350:
        raise ValueError("a floating listener needs at most 350 ms for the primary DNS attempt")
    addresses = {args.listen, args.primary, args.fallback}
    if len(addresses) != 3 or args.listen[0].split(".")[0] == "0":
        raise ValueError("use distinct endpoints and an explicit listening address")
    if args.health_port and (args.listen[0], args.health_port) in addresses:
        raise ValueError("health port overlaps a DNS endpoint")


def notify_ready():
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier:
            notifier.sendto(b"READY=1", address)


def serve(args):
    from contextlib import ExitStack

    checked_endpoints(args)
    dns_slots = threading.BoundedSemaphore(64)
    https_slots = threading.BoundedSemaphore(64)
    if args.https:
        for address in (args.https_primary_source, args.https_backup_source):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind((address, 0))
    with ExitStack() as stack:
        udp = stack.enter_context(UM(args.listen, UDPHandler, floating=args.floating_listen))
        tcp = stack.enter_context(TM(args.listen, TCPHandler, floating=args.floating_listen))
        servers = [udp, tcp]
        for server in servers:
            server.slots = dns_slots
        if args.health_port:
            health = stack.enter_context(TM((args.listen[0], args.health_port), HealthHandler,
                                             floating=args.floating_listen))
            health.slots = threading.BoundedSemaphore(4)
            servers.append(health)
        for destination, port in args.https:
            proxy = stack.enter_context(TM((args.listen[0], port), HTTPSHandler))
            proxy.destination = destination, 443
            proxy.primary_source = args.https_primary_source
            proxy.backup_source = args.https_backup_source
            proxy.slots = https_slots
            servers.append(proxy)
        for server in servers:
            server.allowed_peer = args.allow_peer
            server.primary = args.primary
            server.fallback = args.fallback
            server.primary_budget = args.primary_timeout_ms / 1000
        workers = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers[1:]]
        for worker in workers:
            worker.start()
        try:
            notify_ready()
            udp.serve_forever()
        finally:
            for server, worker in zip(servers[1:], workers):
                server.shutdown()
                worker.join()


SERVICE = "dnscomplex-dns-relay.service"
UNIT = Path("/etc/systemd/system") / SERVICE
EXECUTABLE = Path("/usr/local/lib/dnscomplex-routeros/installed-dns-relay.py")
VIP_SERVICE = "dnscomplex-dns-vip.service"
VIP_UNIT = UNIT.with_name(VIP_SERVICE)
VIP_CONF = Path("/etc/dnscomplex-dns-vip.conf")
KEEPALIVED = Path("/usr/sbin/keepalived")
MANAGED = "# Managed by dnscomplex-dns-relay\n"


def unit_text(args):
    checked_endpoints(args)
    config = []
    for name in ("listen", "allow_peer", "primary", "fallback", "primary_timeout_ms",
                 "health_port", "https_primary_source", "https_backup_source"):
        value = getattr(args, name)
        if value is not None:
            config.extend(("--" + name.replace("_", "-"),
                           f"{value[0]}:{value[1]}" if isinstance(value, tuple) else str(value)))
    if args.floating_listen:
        config.append("--floating-listen")
    for destination, port in args.https:
        config.extend(("--https", f"{destination}:{port}"))
    return (
        MANAGED +
        "[Unit]\nDescription=DNSComplex DNS relay\nAfter=network-online.target\n"
        "Wants=network-online.target\n\n[Service]\nType=notify\nTimeoutStartSec=8s\nDynamicUser=yes\n"
        "NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n"
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
        "Restart=on-failure\nRestartSec=1s\n"
        f"ExecStart=/usr/bin/python3 {EXECUTABLE} " + " ".join(config) +
        "\n\n[Install]\nWantedBy=multi-user.target\n"
    )


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True)


def vrrp_config(args):
    options = (args.vrrp_interface, args.vrrp_local, args.vrrp_peer, args.vrrp_id, args.vrrp_priority)
    if all(value is None for value in options):
        return None
    if any(value is None for value in options):
        raise ValueError("specify all five VRRP options")
    if not args.floating_listen or args.listen[1] != 53 or args.health_port is None:
        raise ValueError("managed VRRP requires --floating-listen with DNS port 53 and --health-port")
    device, local, peer, vrid, priority = options
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", device) or device.startswith("-"):
        raise ValueError("invalid Linux VRRP interface")
    addresses = tuple(map(ipaddress.IPv4Address, (args.listen[0], local, peer)))
    if (len(set(addresses)) != 3 or
            any(ip.is_multicast or ip.is_unspecified or ip.is_loopback or
                ip.is_link_local or int(ip) == 0xffffffff for ip in addresses)):
        raise ValueError("VRRP requires distinct unicast local, peer and virtual IPv4 addresses")
    if {local, peer} & {args.allow_peer} or args.listen in (args.primary, args.fallback):
        raise ValueError("VRRP addresses must be separate from the RouterOS client and its VIP upstream")
    return MANAGED + f"""global_defs {{
    router_id DNSCOMPLEX_{local.replace('.', '_')}
    enable_script_security
    script_user root
}}
vrrp_script dns_ready {{
    script "/usr/bin/systemctl is-active --quiet {SERVICE}"
    interval 0.2
    timeout 0.15
    fall 3
    rise 3
    init_fail
}}
vrrp_instance DNSCOMPLEX_DNS {{
    state BACKUP
    interface {device}
    virtual_router_id {vrid}
    priority {priority}
    version 3
    advert_int 0.2
    unicast_src_ip {local}
    unicast_peer {{
        {peer}
    }}
    check_unicast_src
    nopreempt
    garp_master_delay 0
    garp_master_repeat 3
    virtual_ipaddress {{
        {args.listen[0]}/32 dev {device}
    }}
    track_script {{
        dns_ready
    }}
}}
"""


def validate_vrrp_interface(args):
    output = subprocess.check_output(
        ["ip", "-j", "-4", "address", "show", "dev", args.vrrp_interface], text=True,
    )
    for entry in json.loads(output):
        for address in entry.get("addr_info", ()):
            if address["local"] == args.vrrp_local:
                network = ipaddress.IPv4Network((address["local"], address["prefixlen"]), strict=False)
                if all(ipaddress.IPv4Address(ip) in network for ip in (args.vrrp_peer, args.listen[0])):
                    return
    raise ValueError("the local VRRP address must be assigned on an interface shared with the peer and VIP")


def vrrp_unit():
    return MANAGED + (
        "[Unit]\nDescription=DNSComplex DNS virtual IP\n"
        f"Wants=network-online.target {SERVICE}\nAfter=network-online.target {SERVICE}\n\n"
        "[Service]\nType=notify\nTimeoutStartSec=8s\nRuntimeDirectory=dnscomplex-dns-vip\n"
        "Restart=on-failure\nRestartSec=1s\n"
        f"ExecStart={KEEPALIVED} --dont-fork --log-console --vrrp --use-file={VIP_CONF} "
        "--pid=/run/dnscomplex-dns-vip/main.pid --vrrp_pid=/run/dnscomplex-dns-vip/vrrp.pid\n"
        "\n[Install]\nWantedBy=multi-user.target\n"
    )


def install_service(args):
    config = vrrp_config(args)
    if os.geteuid() != 0:
        raise ValueError("the systemd service installer requires root")
    unit = unit_text(args)
    for path in (UNIT, EXECUTABLE, VIP_UNIT, VIP_CONF):
        if path.exists() or path.is_symlink():
            raise ValueError("remove the existing relay installation first")
    files = [(EXECUTABLE, Path(__file__).read_bytes()), (UNIT, unit.encode())]
    if config is not None:
        if not os.access(KEEPALIVED, os.X_OK):
            raise ValueError("install the Keepalived package before installing a managed VIP")
        validate_vrrp_interface(args)
        files.extend(((VIP_CONF, config.encode()), (VIP_UNIT, vrrp_unit().encode())))
    EXECUTABLE.parent.mkdir(parents=True, exist_ok=True)
    created = []
    attempted = []
    try:
        for path, content in files:
            with path.open("xb") as stream:
                created.append(path)
                stream.write(content)
        if config is not None:
            subprocess.run([str(KEEPALIVED), "--config-test", f"--use-file={VIP_CONF}"], check=True)
        systemctl("daemon-reload")
        for service in (SERVICE, VIP_SERVICE) if config is not None else (SERVICE,):
            attempted.append(service)
            systemctl("enable", "--now", service)
            systemctl("is-active", "--quiet", service)
    except BaseException:
        for service in reversed(attempted):
            if subprocess.run(["systemctl", "disable", "--now", service], check=False).returncode:
                raise RuntimeError(f"failed to roll back {service}; run the relay remover before retrying") from None
        for path in reversed(created):
            path.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise


def remove_service(_args):
    if os.geteuid() != 0:
        raise ValueError("the systemd service remover requires root")
    paths = (UNIT, EXECUTABLE, VIP_UNIT, VIP_CONF)
    if not any(path.exists() or path.is_symlink() for path in paths):
        return
    if any(path.is_symlink() for path in paths):
        raise ValueError("relay service unit ownership did not match")
    if not UNIT.is_file() or not UNIT.read_text().startswith(MANAGED):
        raise ValueError("relay service unit ownership did not match")
    for path in (VIP_UNIT, VIP_CONF):
        if path.exists() and (not path.is_file() or not path.read_text().startswith(MANAGED)):
            raise ValueError("VIP service unit ownership did not match")
    if VIP_UNIT.exists():
        systemctl("disable", "--now", VIP_SERVICE)
    systemctl("disable", "--now", SERVICE)
    for path in (VIP_UNIT, VIP_CONF, UNIT, EXECUTABLE):
        path.unlink(missing_ok=True)
    systemctl("daemon-reload")


def rsc_quote(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("\n", "\\n") + '"'


def render_routeros(args):
    check_https(args, args.ingress)
    if set((args.https_primary_source, args.https_backup_source)) & {args.router, args.client}:
        raise ValueError("HTTPS sources must be separate from RouterOS and the client")
    if any(destination in (args.router, args.client) for destination, _ in args.https):
        raise ValueError("HTTPS destinations must be separate from RouterOS and the client")
    if len({args.client, args.router, args.ingress[0]}) != 3:
        raise ValueError("client, router and ingress must be different IPv4 addresses")
    if args.ingress[1] == args.health_port:
        raise ValueError("ingress health port overlaps DNS")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", args.interface):
        raise ValueError("invalid RouterOS interface")
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", args.mac):
        raise ValueError("invalid client MAC")
    name = "dc-dns-" + args.client.replace(".", "-")
    owner = secrets.token_hex(12)
    marker = "dc-dns-import-" + owner
    ingress, port = args.ingress
    virtual_dns = args.dns_virtual_ip
    if args.dns_ingress and virtual_dns:
        raise ValueError("choose either --dns-ingress or --dns-virtual-ip")
    if bool(args.dns_ingress or virtual_dns) != bool(args.dns_health_port):
        raise ValueError("the separate DNS listener or VIP requires --dns-health-port")
    if virtual_dns:
        address = ipaddress.IPv4Address(virtual_dns)
        if (address.is_multicast or address.is_unspecified or address.is_loopback
                or address.is_link_local or virtual_dns in {
                    ingress, args.client, args.router, args.https_primary_source,
                    args.https_backup_source, *(destination for destination, _ in args.https),
                }):
            raise ValueError("use a distinct unicast IPv4 DNS VIP")
        if args.client_port != 53:
            raise ValueError("RouterOS native DNS listens on port 53")
    if args.dns_ingress:
        dns_host, dns_port = args.dns_ingress
        wrong_host = {ingress, args.client, args.router,
                      args.https_primary_source, args.https_backup_source}
        if not args.https or dns_host in wrong_host or dns_port == args.dns_health_port:
            raise ValueError("split continuity requires a distinct DNS ingress and HTTPS configuration")
        if any(destination == dns_host for destination, _port in args.https):
            raise ValueError("the DNS ingress cannot be an approved HTTPS destination")
    else:
        dns_host, dns_port = args.ingress

    def health_probe(host, probe_port):
        return (
            f':local result [/tool fetch url="http://{host}:{probe_port}/healthz" '
            f'src-address={args.router} output=none as-value duration=2s idle-timeout=1s http-max-redirect-count=0]\n'
            ':set ready (($result->"status") = "finished")'
        )

    groups = [(name, "", health_probe(ingress, args.health_port))]
    if args.dns_ingress or virtual_dns:
        groups = [(name, "https-", health_probe(ingress, args.health_port))]
    if args.dns_ingress:
        groups.append((name + "-dns", "dns-", health_probe(dns_host, args.dns_health_port)))
    current = f'[/system scheduler find where name="{name}" and comment="{owner}"]'
    rules = f'[/ip firewall nat find where comment~"^{name}-{owner}-"]'
    mangle_rules = f'[/ip firewall mangle find where comment~"^{name}-{owner}-"]'
    owned = f'[:len {current}] = 1'
    cleanup = "\n".join((
        *(f'/system scheduler remove [find where name="{job}" and comment="{owner}"]'
          for job, _kind, _health in groups),
        f'/ip firewall nat remove {rules}',
        f'/ip firewall mangle remove {mangle_rules}',
        *(f'/system script remove [find where name="{job}" and comment="{owner}"]'
          for job, _kind, _health in groups),
    ))
    conflicts = ' || '.join(
        f'[:len [/system {item} find where name="{job}"]] > 0'
        for job, _kind, _health in groups for item in ("scheduler", "script")
    )
    expired = f':if ([:timestamp] >= $deadline || [:timestamp] < $started) do={{ {cleanup}; :exit }}'
    install = [
        "# Scoped continuity overlay. HTTPS is enabled only for approved, dedicated destinations.",
        "{",
        f':if ([:len [/system script find where name="{marker}"]] > 0) do={{ :error "generate a new install file" }}',
        f':if ({conflicts} || '
        f'[:len [/ip firewall nat find where comment~"^{name}-"]] > 0 || '
        f'[:len [/ip firewall mangle find where comment~"^{name}-"]] > 0) do={{ :error "remove previous DNS ingress first" }}' ,
    ]
    if virtual_dns:
        install.extend((
            f':if ([:tostr [/ip dns get servers]] != "{virtual_dns}" || '
            '[:len [/ip dns get dynamic-servers]] > 0 || [/ip dns get use-doh-server] != "" || '
            '![/ip dns get allow-remote-requests] || [/ip dns get query-server-timeout] != 450ms || '
            '[/ip dns get query-total-timeout] != 1350ms) do={ :error "configure the RouterOS native DNS VIP and timeouts first" }',
            ':local ready false',
            f':do {{ {health_probe(virtual_dns, args.dns_health_port)} }} on-error={{}}',
            ':if (!$ready) do={ :error "DNS VIP health check failed" }',
        ))
    for _job, kind, health in groups:
        if virtual_dns and not args.https:
            continue
        label = kind.rstrip("-").upper() if kind else "DNS"
        install.extend((
            ':local ready false',
            f':do {{ {health} }} on-error={{}}',
            f':if (!$ready) do={{ :error "{label} ingress health check failed" }}',
        ))
    install.append(':onerror installError in={')
    if args.https:
        install.extend((
            ':if ([:len [/routing table find where name="dnscomplex-observed" and fib=yes and disabled=no]] != 1) do={ :error "import the single-node observed routing table first" }',
            f':if ([:len [/ip firewall address-list find where list="dnscomplex-observed-clients" and address={args.client} and disabled=no]] != 1) do={{ :error "enroll the HTTPS client in observed routing first" }}',
            ':local blackhole [/ip route find where routing-table="dnscomplex-observed" and comment="dnscomplex-observed-fail-closed" and dst-address="0.0.0.0/0"]',
            ':if ([:len $blackhole] != 1) do={ :error "observed route requires its blackhole fallback" }',
            ':if ([/ip route get $blackhole disabled] || ![/ip route get $blackhole blackhole]) do={ :error "observed blackhole fallback must be enabled" }',
        ))
        scope = (f'in-interface={args.interface} src-address={args.client} '
                 f'src-mac-address={args.mac}')
        approved = "dnscomplex-maintenance-default"
        for index, (destination, listener) in enumerate(args.https):
            prefix = f"{name}-{owner}"
            match = f'dst-address={destination} dst-address-list={approved} protocol=tcp dst-port=443'
            exemption = f"{prefix}-ingress-https-{index}"
            dstnat = f"{prefix}-dst-https-{index}"
            srcnat = f"{prefix}-src-https-{index}"
            install.extend((
                f':if ([:len [/ip firewall address-list find where list="{approved}" and address={destination} and disabled=no]] = 0) do={{ :error "HTTPS destination {destination} is not approved" }}',
                ':local mangleFirst [:pick [/ip firewall mangle find where dynamic=no] 0]',
                f'/ip firewall mangle add chain=prerouting {scope} {match} action=accept disabled=yes comment="{exemption}"',
                f':if ([:len $mangleFirst] > 0) do={{ /ip firewall mangle move [find where comment="{exemption}"] $mangleFirst }}',
            ))
            for lane, source, action in (
                ("primary", args.https_primary_source, "mark-routing new-routing-mark=dnscomplex-observed passthrough=no"),
                ("backup", args.https_backup_source, "accept"),
            ):
                rule = f"{prefix}-{lane}-https-{index}"
                install.extend((
                    f'/ip firewall mangle add chain=prerouting in-interface={args.interface} src-address={source} {match} action={action} comment="{rule}"',
                    f':if ([:len $mangleFirst] > 0) do={{ /ip firewall mangle move [find where comment="{rule}"] $mangleFirst }}',
                ))
            install.extend((
                ':local natFirst [:pick [/ip firewall nat find where dynamic=no] 0]',
                f'/ip firewall nat add chain=srcnat src-address={args.client} dst-address={ingress} protocol=tcp dst-port={listener} action=src-nat to-addresses={args.router} comment="{srcnat}"',
                f'/ip firewall nat add chain=dstnat {scope} {match} action=dst-nat to-addresses={ingress} to-ports={listener} disabled=yes comment="{dstnat}"',
                f':if ([:len $natFirst] > 0) do={{ /ip firewall nat move [find where comment="{srcnat}"] $natFirst; /ip firewall nat move [find where comment="{dstnat}"] $natFirst }}',
            ))
    dns_kind = "dns-" if args.dns_ingress else ""
    for proto in ("udp", "tcp"):
        if virtual_dns:
            local_dns = (
                f'in-interface={args.interface} src-address={args.client} src-mac-address={args.mac} '
                f'dst-address={args.router} protocol={proto} dst-port=53 action=accept'
            )
            for table, chain in (("mangle", "prerouting"), ("nat", "dstnat")):
                comment = f"{name}-{owner}-local-{table}-{proto}"
                install.extend((
                    f':local first [:pick [/ip firewall {table} find where dynamic=no] 0]',
                    f'/ip firewall {table} add chain={chain} {local_dns} comment="{comment}"',
                    f':if ([:len $first] > 0) do={{ /ip firewall {table} move [find where comment="{comment}"] $first }}',
                ))
            continue
        install.extend((
            ':local firstMangle [:pick [/ip firewall mangle find where dynamic=no] 0]',
            f'/ip firewall mangle add chain=prerouting in-interface={args.interface} src-address={args.client} '
            f'src-mac-address={args.mac} dst-address={args.router} protocol={proto} dst-port={args.client_port} '
            f'action=accept disabled=yes comment="{name}-{owner}-ingress-{dns_kind}{proto}"',
            f':if ([:len $firstMangle] > 0) do={{ /ip firewall mangle move [find where comment="{name}-{owner}-ingress-{dns_kind}{proto}"] $firstMangle }}',
        ))
        install.append(':local first [:pick [/ip firewall nat find] 0]')
        install.append(
            f'/ip firewall nat add chain=srcnat src-address={args.client} dst-address={dns_host} '
            f'protocol={proto} dst-port={dns_port} action=src-nat to-addresses={args.router} '
            f'comment="{name}-{owner}-src-{proto}"'
        )
        install.append(
            f'/ip firewall nat add chain=dstnat in-interface={args.interface} src-address={args.client} '
            f'src-mac-address={args.mac} dst-address={args.router} protocol={proto} dst-port={args.client_port} '
            f'action=dst-nat to-addresses={dns_host} to-ports={dns_port} comment="{name}-{owner}-dst-{dns_kind}{proto}" '
            'disabled=yes'
        )
        install.append(
            f':if ([:len $first] > 0) do={{ /ip firewall nat move [find where comment="{name}-{owner}-src-{proto}"] $first; '
            f'/ip firewall nat move [find where comment="{name}-{owner}-dst-{dns_kind}{proto}"] $first }}'
        )
    if args.trial_seconds:
        install.extend((
            ':local started [:timestamp]',
            f':local deadline ($started + {args.trial_seconds}s)',
        ))
    enables = []
    for job, kind, health in groups:
        installed = f'{owned} && [:len [/system scheduler find where name="{job}" and comment="{owner}"]] = 1'
        redirects = f'[/ip firewall nat find where comment~"^{name}-{owner}-dst-{kind}"]'
        exemptions = f'[/ip firewall mangle find where comment~"^{name}-{owner}-ingress-{kind}"]'
        enable = f"/ip firewall mangle enable {exemptions}; /ip firewall nat enable {redirects}"
        disable = f"/ip firewall nat disable {redirects}; /ip firewall mangle disable {exemptions}"
        body = (
            f':if (!({installed})) do={{ :exit }}',
            *((expired,) if args.trial_seconds else ()),
            ':if ([/system script job print count-only as-value where script=[:jobname]] > 1) do={ :exit }',
            f':local sample do={{ :local ready false; :do {{ {health} }} on-error={{}}; :return $ready }}',
            ':local ready false',
            ':local elapsed [:time { :set ready [$sample] }]',
            f':if (!({installed})) do={{ :exit }}',
            f':local rule [:pick {redirects} 0]',
            ':if ([:len $rule] = 0) do={ :exit }',
            ':if ($ready != [/ip firewall nat get $rule disabled]) do={ :exit }',
            ':if ($elapsed < 800ms) do={ :delay (800ms - $elapsed) }',
            ':if ([$sample] != $ready) do={ :exit }',
            f':if ({installed}) do={{',
            *((expired,) if args.trial_seconds else ()),
            f'  :if ($ready) do={{ {enable} }} else={{ {disable} }}',
            *((f'  :log info ("{job} continuity ready=" . $ready)',) if kind else ()),
            '}',
        )
        script = rsc_quote("\n".join(body))
        if args.trial_seconds:
            script = f'({rsc_quote(":local started ")} . $started . {rsc_quote(chr(10)+":local deadline ")} . $deadline . {rsc_quote(chr(10))} . {script})'
        install.extend((
            f'/system script add name="{job}" comment="{owner}" source={script} policy=read,write,test',
            f'/system scheduler add name="{job}" comment="{owner}" interval=2s start-time=startup on-event="{job}" policy=read,write,test',
        ))
        enables.append(enable)
    install.extend((
        *enables,
        f'/system script add name="{marker}" source="" comment="{owner}" policy=read',
        '} do={',
        cleanup,
        ':error $installError',
        '}',
        '}',
    ))
    remove = f'{{\n:if ({owned}) do={{\n{cleanup}\n}}\n}}\n'
    args.output.mkdir(parents=True, exist_ok=True)
    for filename, content in (("install.rsc", "\n".join(install)+"\n"), ("remove.rsc", remove)):
        with (args.output / filename).open("x") as stream:
            stream.write(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if len(sys.argv) > 1 and sys.argv[1] in ("install", "remove", "render-routeros"):
        operations = parser.add_subparsers(dest="operation", required=True)
        install = operations.add_parser("install")
        configure_serve(install)
        install.add_argument("--vrrp-interface")
        install.add_argument("--vrrp-local", type=ipv4)
        install.add_argument("--vrrp-peer", type=ipv4)
        install.add_argument("--vrrp-id", type=bounded_int(1, 255))
        install.add_argument("--vrrp-priority", type=bounded_int(1, 254))
        install.set_defaults(operation_fn=install_service)
        operations.add_parser("remove").set_defaults(operation_fn=remove_service)
        render = operations.add_parser("render-routeros")
        render.add_argument("--router", type=ipv4, required=True)
        render.add_argument("--client", type=ipv4, required=True)
        render.add_argument("--mac", required=True)
        render.add_argument("--interface", required=True)
        render.add_argument("--ingress", type=endpoint, required=True)
        render.add_argument("--health-port", type=bounded_int(1024, 65535), required=True)
        render.add_argument("--dns-ingress", type=endpoint, help="separate DNS continuity listener")
        render.add_argument("--dns-virtual-ip", type=ipv4,
                            help="keep client DNS at RouterOS with a highly available upstream VIP")
        render.add_argument("--dns-health-port", type=bounded_int(1024, 65535))
        render.add_argument("--trial-seconds", type=bounded_int(20, 900))
        render.add_argument("--client-port", type=bounded_int(1, 65535), default=53)
        configure_https(render)
        render.add_argument("--output", type=Path, required=True)
        render.set_defaults(operation_fn=render_routeros)
    else:
        configure_serve(parser)
        parser.set_defaults(operation_fn=serve)
    args = parser.parse_args()
    if hasattr(args, "floating_listen") and args.primary_timeout_ms is None:
        args.primary_timeout_ms = 350 if args.floating_listen else 550
    try:
        args.operation_fn(args)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
