#!/usr/bin/env python3
"""Forward DNS to a primary, retrying unanswered queries on a separate resolver."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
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


def configure_serve(parser):
    parser.add_argument("--listen", type=endpoint, required=True)
    parser.add_argument("--allow-peer", type=ipv4, required=True)
    parser.add_argument("--primary", type=endpoint, required=True)
    parser.add_argument("--fallback", type=endpoint, required=True)
    parser.add_argument("--primary-timeout-ms", type=bounded_int(100, 950), default=550)
    parser.add_argument("--health-port", type=bounded_int(1024, 65535))


def checked_endpoints(args):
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
    slots = threading.BoundedSemaphore(64)
    with ExitStack() as stack:
        udp = stack.enter_context(UM(args.listen, UDPHandler))
        tcp = stack.enter_context(TM(args.listen, TCPHandler))
        servers = [udp, tcp]
        if args.health_port:
            servers.append(stack.enter_context(TM((args.listen[0], args.health_port), HealthHandler)))
        for server in servers:
            server.allowed_peer = args.allow_peer
            server.primary = args.primary
            server.fallback = args.fallback
            server.primary_budget = args.primary_timeout_ms / 1000
            server.slots = slots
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


def unit_text(args):
    checked_endpoints(args)
    config = []
    for name in ("listen", "allow_peer", "primary", "fallback", "primary_timeout_ms", "health_port"):
        value = getattr(args, name)
        if value is not None:
            config.extend(("--" + name.replace("_", "-"),
                           f"{value[0]}:{value[1]}" if isinstance(value, tuple) else str(value)))
    return (
        "# Managed by dnscomplex-dns-relay\n"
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


def install_service(args):
    if os.geteuid() != 0:
        raise ValueError("the systemd service installer requires root")
    unit = unit_text(args)
    if UNIT.exists() or EXECUTABLE.exists() or UNIT.is_symlink() or EXECUTABLE.is_symlink():
        raise ValueError("remove the existing relay installation first")
    EXECUTABLE.parent.mkdir(parents=True, exist_ok=True)
    created = []
    try:
        for path, content in ((EXECUTABLE, Path(__file__).read_bytes()), (UNIT, unit.encode())):
            with path.open("xb") as stream:
                created.append(path)
                stream.write(content)
        systemctl("daemon-reload")
        systemctl("enable", "--now", SERVICE)
        systemctl("is-active", "--quiet", SERVICE)
    except BaseException:
        if UNIT in created:
            subprocess.run(["systemctl", "disable", "--now", SERVICE], check=False)
        for path in reversed(created):
            path.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise


def remove_service(_args):
    if os.geteuid() != 0:
        raise ValueError("the systemd service remover requires root")
    if not UNIT.exists() and not EXECUTABLE.exists():
        return
    if UNIT.is_symlink() or EXECUTABLE.is_symlink() or not UNIT.read_text().startswith("# Managed by dnscomplex-dns-relay\n"):
        raise ValueError("relay service unit ownership did not match")
    systemctl("disable", "--now", SERVICE)
    UNIT.unlink()
    EXECUTABLE.unlink(missing_ok=True)
    systemctl("daemon-reload")


def rsc_quote(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("\n", "\\n") + '"'


def render_routeros(args):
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
    health = (
        f':local result [/tool fetch url="http://{ingress}:{args.health_port}/healthz" '
        f'src-address={args.router} output=none as-value duration=2s idle-timeout=1s http-max-redirect-count=0]\n'
        ':set ready (($result->"status") = "finished")'
    )
    current = f'[/system scheduler find where name="{name}" and comment="{owner}"]'
    rules = f'[/ip firewall nat find where comment~"^{name}-{owner}-"]'
    redirects = f'[/ip firewall nat find where comment~"^{name}-{owner}-dst-"]'
    exemptions = f'[/ip firewall mangle find where comment~"^{name}-{owner}-dns-"]'
    enable = f"/ip firewall mangle enable {exemptions}; /ip firewall nat enable {redirects}"
    disable = f"/ip firewall nat disable {redirects}; /ip firewall mangle disable {exemptions}"
    owned = f'[:len {current}] = 1'
    cleanup = "\n".join((
        f'/system scheduler remove {current}',
        f'/ip firewall nat remove {rules}',
        f'/ip firewall mangle remove {exemptions}',
        f'/system script remove [find where name="{name}" and comment="{owner}"]',
    ))
    body = [f':if (!({owned})) do={{ :exit }}']
    if args.trial_seconds:
        # Both checks use RouterOS wall time. Fail closed after a backward jump.
        body.append(f':if ([:timestamp] >= $deadline || [:timestamp] < $started) do={{ {cleanup}; :exit }}')
    body.extend((
        f':if ([/system script job print count-only as-value where script=[:jobname]] > 1) do={{ :exit }}',
        f':local sample do={{ :local ready false; :do {{ {health} }} on-error={{}}; :return $ready }}',
        ':local ready false',
        ':local elapsed [:time { :set ready [$sample] }]',
        f':if (!({owned})) do={{ :exit }}',
        f':local rule [:pick {redirects} 0]',
        ':if ([:len $rule] = 0) do={ :exit }',
        ':if ($ready != [/ip firewall nat get $rule disabled]) do={ :exit }',
        ':if ($elapsed < 800ms) do={ :delay (800ms - $elapsed) }',
        ':if ([$sample] != $ready) do={ :exit }',
        f':if ({owned}) do={{',
        *( (f':if ([:timestamp] >= $deadline || [:timestamp] < $started) do={{ {cleanup}; :exit }}',) if args.trial_seconds else () ),
        f'  :if ($ready) do={{ {enable} }} else={{ {disable} }}',
        '}',
    ))
    script = rsc_quote("\n".join(body))
    install = [
        "# Scoped DNS ingress overlay. Existing DHCP, DNS and routing settings stay in place.",
        "{",
        f':if ([:len [/system script find where name="{marker}"]] > 0) do={{ :error "generate a new install file" }}',
        f':if ([:len [/system scheduler find where name="{name}"]] > 0 || [:len [/system script find where name="{name}"]] > 0 || '
        f'[:len [/ip firewall nat find where comment~"^{name}-"]] > 0 || '
        f'[:len [/ip firewall mangle find where comment~"^{name}-"]] > 0) do={{ :error "remove previous DNS ingress first" }}' ,
        ':local ready false',
        f':do {{ {health} }} on-error={{}}',
        ':if (!$ready) do={ :error "DNS ingress health check failed" }',
        ':onerror installError in={',
    ]
    for proto in ("udp", "tcp"):
        install.extend((
            ':local firstMangle [:pick [/ip firewall mangle find where dynamic=no] 0]',
            f'/ip firewall mangle add chain=prerouting in-interface={args.interface} src-address={args.client} '
            f'src-mac-address={args.mac} dst-address={args.router} protocol={proto} dst-port={args.client_port} '
            f'action=accept disabled=yes comment="{name}-{owner}-dns-{proto}"',
            f':if ([:len $firstMangle] > 0) do={{ /ip firewall mangle move [find where comment="{name}-{owner}-dns-{proto}"] $firstMangle }}',
        ))
        install.append(':local first [:pick [/ip firewall nat find] 0]')
        install.append(
            f'/ip firewall nat add chain=srcnat src-address={args.client} dst-address={ingress} '
            f'protocol={proto} dst-port={port} action=src-nat to-addresses={args.router} '
            f'comment="{name}-{owner}-src-{proto}"'
        )
        install.append(
            f'/ip firewall nat add chain=dstnat in-interface={args.interface} src-address={args.client} '
            f'src-mac-address={args.mac} dst-address={args.router} protocol={proto} dst-port={args.client_port} '
            f'action=dst-nat to-addresses={ingress} to-ports={port} comment="{name}-{owner}-dst-{proto}" '
            'disabled=yes'
        )
        install.append(
            f':if ([:len $first] > 0) do={{ /ip firewall nat move [find where comment="{name}-{owner}-src-{proto}"] $first; '
            f'/ip firewall nat move [find where comment="{name}-{owner}-dst-{proto}"] $first }}'
        )
    if args.trial_seconds:
        install.extend((
            ':local started [:timestamp]',
            f':local deadline ($started + {args.trial_seconds}s)',
            f':local body ({rsc_quote(":local started ")} . $started . {rsc_quote(chr(10)+":local deadline ")} . $deadline . {rsc_quote(chr(10))} . {script})',
        ))
        script = "$body"
    install.extend((
        f'/system script add name="{name}" comment="{owner}" source={script} policy=read,write,test',
        f'/system scheduler add name="{name}" comment="{owner}" interval=2s start-time=startup on-event="{name}" policy=read,write,test',
        enable,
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
        install.set_defaults(operation_fn=install_service)
        operations.add_parser("remove").set_defaults(operation_fn=remove_service)
        render = operations.add_parser("render-routeros")
        render.add_argument("--router", type=ipv4, required=True)
        render.add_argument("--client", type=ipv4, required=True)
        render.add_argument("--mac", required=True)
        render.add_argument("--interface", required=True)
        render.add_argument("--ingress", type=endpoint, required=True)
        render.add_argument("--health-port", type=bounded_int(1024, 65535), required=True)
        render.add_argument("--trial-seconds", type=bounded_int(20, 900))
        render.add_argument("--client-port", type=bounded_int(1, 65535), default=53)
        render.add_argument("--output", type=Path, required=True)
        render.set_defaults(operation_fn=render_routeros)
    else:
        configure_serve(parser)
        parser.set_defaults(operation_fn=serve)
    args = parser.parse_args()
    try:
        args.operation_fn(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
