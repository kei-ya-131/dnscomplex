#!/usr/bin/env python3
"""Disposable, isolated PureVPN IKEv2 candidate probe.

This module is Linux-only and requires root, strongSwan, iproute2,
util-linux, curl, and slirp4netns.  It never talks to the host's VICI socket:
each probe runs charon in a fresh network and mount namespace with a private
``/run`` and a private swanctl configuration.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit


CATALOG_SUFFIXES = ("ptoserver.com", "pointtoserver.com", "dnsdialer.com")
SERVICE_URLS = {
    "openai": "https://api.openai.com/v1/models",
    "chatgpt": "https://chatgpt.com/",
    "claude": "https://claude.ai/",
}
GEO_URL = "https://www.cloudflare.com/cdn-cgi/trace"
ALLOWED_SERVICES = frozenset(SERVICE_URLS)
AI_COUNTRIES = frozenset({"US", "JP", "TW", "GB", "AU"})
MAX_BODY_BYTES = 256 * 1024
XFRM_IF_ID = 0x6D31


class ProbeError(Exception):
    """A safe, user-facing probe failure without command output or secrets."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _profile_name(profile: Any) -> str:
    name = profile.get("name") if isinstance(profile, dict) else profile
    if name not in ("ai", "cn"):
        raise ProbeError("invalid_profile")
    return name


def _validate_host(hostname: str) -> str:
    if not isinstance(hostname, str) or len(hostname) > 253:
        raise ProbeError("invalid_hostname")
    value = hostname.rstrip(".").lower()
    try:
        ascii_name = value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ProbeError("invalid_hostname") from None
    labels = ascii_name.split(".")
    if (not ascii_name or any(not label or len(label) > 63 or label[0] == "-" or
                              label[-1] == "-" or
                              not re.fullmatch(r"[a-z0-9-]+", label)
                              for label in labels)):
        raise ProbeError("invalid_hostname")
    if not any(ascii_name.endswith("." + suffix) for suffix in CATALOG_SUFFIXES):
        raise ProbeError("hostname_outside_catalog")
    return ascii_name


def _public_ipv4(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        raise ProbeError("invalid_public_ipv4") from None
    if address.version != 4 or not address.is_global:
        raise ProbeError("invalid_public_ipv4")
    return str(address)


def _resolve_public_a(hostname: str) -> str:
    try:
        records = socket.getaddrinfo(hostname, 500, socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        raise ProbeError("hostname_resolution_failed") from None
    addresses = []
    for record in records:
        try:
            address = _public_ipv4(record[4][0])
        except ProbeError:
            continue
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ProbeError("hostname_has_no_public_a")
    return addresses[0]


def _checked_services(profile: str, services: Any) -> list[str]:
    if isinstance(services, str):
        services = [services]
    if not isinstance(services, (list, tuple)):
        raise ProbeError("invalid_services")
    normalized = []
    for item in services:
        if item not in ALLOWED_SERVICES:
            raise ProbeError("unsupported_service")
        if item not in normalized:
            normalized.append(item)
    if profile == "ai" and not normalized:
        raise ProbeError("no_ai_services_selected")
    if profile == "cn" and normalized:
        raise ProbeError("cn_probe_uses_geo_only")
    return normalized


def _read_body(response: Any) -> str:
    body = response.get("body", "")
    if isinstance(body, bytes):
        if len(body) > MAX_BODY_BYTES:
            raise ProbeError("response_too_large")
        return body.decode("utf-8", "replace")
    if not isinstance(body, str) or len(body.encode("utf-8", "replace")) > MAX_BODY_BYTES:
        raise ProbeError("response_too_large")
    return body


def _same_origin_final_url(final_url: Any, expected: str) -> bool:
    if not isinstance(final_url, str):
        return False
    actual, target = urlsplit(final_url), urlsplit(expected)
    return (actual.scheme == "https" and actual.hostname == target.hostname and
            actual.port in (None, 443) and actual.username is None and
            actual.password is None)


def _trace_geo(body: str) -> tuple[str, str]:
    values = {}
    for line in body.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in ("ip", "loc"):
            values[key] = value.strip()
    exit_ip = _public_ipv4(values.get("ip", ""))
    country = values.get("loc", "")
    if not re.fullmatch(r"[A-Z]{2}", country):
        raise ProbeError("geo_country_missing")
    return country, exit_ip


def _openai_response_ok(status: int, body: str) -> bool:
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return False
    if status == 200:
        return isinstance(payload, dict) and isinstance(payload.get("data"), list)
    if status == 401 and isinstance(payload, dict):
        error = payload.get("error")
        if not isinstance(error, dict):
            return False
        code = str(error.get("code", "")).lower()
        message = str(error.get("message", "")).strip().lower()
        return (code in {"missing_api_key", "invalid_api_key"} or
                message in {
                    "missing bearer authentication in header",
                    "missing bearer or basic authentication in header",
                    "incorrect api key provided",
                })
    return False


def _service_response_ok(service: str, status: int, body: str) -> bool:
    if service == "openai":
        return _openai_response_ok(status, body)
    if status != 200:
        return False
    sample = body[:MAX_BODY_BYTES].lower()
    if service == "chatgpt":
        return "chatgpt" in sample and ("openai" in sample or "chatgpt" in sample)
    if service == "claude":
        return "claude" in sample and ("anthropic" in sample or "claude" in sample)
    return False


def verify_services(fetch: Callable[[str], dict], profile: Any,
                    services: Any) -> dict[str, Any]:
    """Verify public IPv4 geo and selected AI services through ``fetch``.

    ``fetch(url)`` must perform HTTPS with certificate verification and return
    ``{status: int, final_url: str, body: bytes|str, latency_ms?: number}``.
    It must not follow cross-origin redirects. Only fixed URLs in this module
    are requested, so callers can pin their resolved A records and temporary
    firewall allowances to this list.
    """
    started = time.monotonic()
    name = _profile_name(profile)
    chosen = _checked_services(name, services)
    attempts: list[dict[str, Any]] = []
    successes: list[str] = []
    country = None
    exit_ip = None
    geo_latency_samples = []
    service_latency_samples = []

    def request(url: str, service: str) -> tuple[int, str]:
        try:
            response = fetch(url)
            status = response.get("status")
            if isinstance(status, bool) or not isinstance(status, int):
                raise ProbeError("invalid_http_status")
            final_url = response.get("final_url", url)
            if not _same_origin_final_url(final_url, url):
                raise ProbeError("unexpected_final_url")
            body = _read_body(response)
            duration = response.get("latency_ms")
            if isinstance(duration, (int, float)) and not isinstance(duration, bool) and duration >= 0:
                (geo_latency_samples if service == "geo" else service_latency_samples).append(float(duration))
            attempts.append({"service": service, "url": url, "status": status, "passed": False})
            return status, body
        except ProbeError as exc:
            attempts.append({"service": service, "url": url, "reason": exc.reason})
            raise
        except Exception:
            attempts.append({"service": service, "url": url, "reason": "fetch_failed"})
            raise ProbeError("fetch_failed") from None

    try:
        status, geo_body = request(GEO_URL, "geo")
        if status != 200:
            raise ProbeError("geo_http_failed")
        country, exit_ip = _trace_geo(geo_body)
        attempts[-1]["passed"] = True
        if name == "cn":
            if country == "HK":
                raise ProbeError("cn_rejected_hk_exit")
            if country != "CN":
                raise ProbeError("cn_exit_not_mainland")
            successes.append("geo:CN")
        else:
            if country == "HK":
                raise ProbeError("ai_rejected_hk_exit")
            if country not in AI_COUNTRIES:
                raise ProbeError("ai_exit_country_not_allowed")
            successes.append("geo:" + country)

        service_passes = {}
        for service in chosen:
            service_passes[service] = 0
            for _ in range(3):
                url = SERVICE_URLS[service]
                try:
                    status, body = request(url, service)
                    passed = _service_response_ok(service, status, body)
                    attempts[-1]["passed"] = passed
                    if passed:
                        service_passes[service] += 1
                        successes.append(service)
                except ProbeError:
                    # Keep trying this service and the remaining services so
                    # each candidate has a full, comparable stability sample.
                    continue

        failed_services = [service for service, count in service_passes.items() if count < 2]
        latency = (statistics.median(service_latency_samples) if service_latency_samples else
                   statistics.median(geo_latency_samples) if geo_latency_samples else
                   (time.monotonic() - started) * 1000)

        return {
            "passed": not failed_services, "country": country, "exit_ip": exit_ip,
            "successes": successes, "attempts": attempts,
            "latency_ms": int(latency),
            "reason": "verified" if not failed_services else "service_stability_below_threshold",
        }
    except ProbeError as exc:
        return {
            "passed": False, "country": country, "exit_ip": exit_ip,
            "successes": successes, "attempts": attempts,
            "latency_ms": int(statistics.median(service_latency_samples) if service_latency_samples else
                               statistics.median(geo_latency_samples) if geo_latency_samples else
                               (time.monotonic() - started) * 1000),
            "reason": exc.reason,
        }


def _remaining(deadline: float) -> float:
    value = deadline - time.monotonic()
    if value <= 0:
        raise ProbeError("probe_deadline_exceeded")
    return value


def _run(command: list[str], deadline: float, *, input_text: str | None = None,
         check: bool = True) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(command, input=input_text, capture_output=True,
                                text=True, timeout=max(0.1, _remaining(deadline)))
    except FileNotFoundError:
        raise ProbeError("missing_probe_dependency") from None
    except subprocess.TimeoutExpired:
        raise ProbeError("probe_command_timeout") from None
    if check and result.returncode:
        raise ProbeError("probe_command_failed")
    return result


def _quote(value: str) -> str:
    if not isinstance(value, str) or not value or any(ord(char) < 32 for char in value):
        raise ProbeError("invalid_credential_or_identity")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _write_private_config(directory: Path, peer_ip: str, username: str,
                          password: str, remote_id: str) -> None:
    swanctl_dir = directory / "swanctl"
    swanctl_dir.mkdir(mode=0o700)
    ca_dir = Path("/etc/swanctl/x509ca")
    if not ca_dir.is_dir():
        raise ProbeError("strongswan_ca_directory_missing")
    # The private swanctl directory is bind-mounted over the original path.
    # A symlink back to that mount would point to itself inside the probe.
    shutil.copytree(ca_dir, swanctl_dir / "x509ca")
    config = f'''connections {{
  candidate {{
    version = 2
    remote_addrs = {peer_ip}
    vips = 0.0.0.0
    unique = never
    encap = yes
    proposals = aes256-sha256-modp2048,aes128-sha256-modp2048
    local {{
      auth = eap-mschapv2
      eap_id = {_quote(username)}
    }}
    remote {{
      auth = pubkey
      id = {_quote(remote_id)}
    }}
    children {{
      candidate {{
        local_ts = 0.0.0.0/0
        remote_ts = 0.0.0.0/0
        if_id_in = {XFRM_IF_ID}
        if_id_out = {XFRM_IF_ID}
        esp_proposals = aes256-sha256,aes128-sha256
        start_action = none
        close_action = none
      }}
    }}
  }}
}}
secrets {{
  eap-candidate {{
    id = {_quote(username)}
    secret = {_quote(password)}
  }}
}}
'''
    (swanctl_dir / "swanctl.conf").write_text(config, encoding="utf-8")
    os.chmod(swanctl_dir / "swanctl.conf", 0o600)
    strongswan_conf = directory / "strongswan.conf"
    strongswan_conf.write_text('''
charon {
    install_routes = no
    load_modular = no
    load = aes sha2 sha1 md5 mgf1 random nonce x509 revocation constraints pubkey pkcs1 pem openssl gcrypt pkcs8 gmp hmac kdf drbg kernel-netlink socket-default vici eap-identity eap-mschapv2
}
''', encoding="ascii")
    os.chmod(strongswan_conf, 0o600)


def _service_host(url: str) -> str:
    return urlsplit(url).hostname or ""


def _curl_fetch(url: str, addresses: dict[str, str], deadline: float,
                namespace_pid: int) -> dict[str, Any]:
    parsed = urlsplit(url)
    host = parsed.hostname
    if parsed.scheme != "https" or not host or host not in addresses:
        raise ProbeError("unapproved_service_url")
    command = [
        "nsenter", "--target", str(namespace_pid), "--mount", "--net", "--",
        "env", "-u", "HTTP_PROXY", "-u", "HTTPS_PROXY", "-u", "ALL_PROXY",
        "-u", "http_proxy", "-u", "https_proxy", "-u", "all_proxy",
        "curl", "--silent", "--show-error", "--ipv4", "--interface", "xfrm-probe",
        "--connect-timeout", str(max(1, min(5, int(_remaining(deadline))))),
        "--max-time", str(max(1, min(8, int(_remaining(deadline))))),
        "--max-filesize", str(MAX_BODY_BYTES),
        "--resolve", f"{host}:443:{addresses[host]}",
        "--output", "-", "--write-out", "\n__PUREVPN_HTTP__%{http_code}\n__PUREVPN_URL__%{url_effective}\n",
        url,
    ]
    started = time.monotonic()
    result = _run(command, deadline, check=False)
    if result.returncode:
        raise ProbeError("service_fetch_failed")
    body, marker, metadata = result.stdout.rpartition("\n__PUREVPN_HTTP__")
    if not marker:
        raise ProbeError("service_fetch_failed")
    status_text, marker, final_url = metadata.partition("\n__PUREVPN_URL__")
    if not marker or not status_text.isdigit():
        raise ProbeError("service_fetch_failed")
    return {"status": int(status_text), "final_url": final_url.strip(),
            "body": body, "latency_ms": (time.monotonic() - started) * 1000}


def _swanctl(pid: int, deadline: float, *args: str,
             check: bool = True) -> subprocess.CompletedProcess:
    return _run(["nsenter", "--target", str(pid), "--mount", "--net", "--",
                 "env", "-u", "STRONGSWAN_CONF", "-u", "SWANCTL_DIR",
                 "swanctl", *args, "--uri", "unix:///var/run/charon.vici"],
                deadline, check=check)


def _has_installed_candidate(sas: str) -> bool:
    return any("candidate:" in block and "INSTALLED" in block
               for block in re.split(r"(?m)^  (?=\S)", sas))


def _kill(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def _probe_linux(hostname: str, name: str, services: list[str], username: str,
                 password: str, remote_id: str, deadline: float) -> dict[str, Any]:
    peer_ip = _resolve_public_a(hostname)
    required = ("unshare", "nsenter", "slirp4netns", "ip", "nft", "mount", "swanctl",
                "curl", "/usr/lib/ipsec/charon")
    if any(shutil.which(item) is None if not item.startswith("/") else not Path(item).exists()
           for item in required):
        raise ProbeError("missing_probe_dependency")
    config_root = Path(tempfile.mkdtemp(prefix="purevpn-probe-"))
    os.chmod(config_root, 0o700)
    namespace = slirp = charon = None
    try:
        _write_private_config(config_root, peer_ip, username, password, remote_id)
        namespace_command = [
            "unshare", "--net", "--mount", "--propagation", "private",
            "sh", "-ec",
            'mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run; '
            'mount --bind "$1" /etc/swanctl; '
            'mount --bind "$2" /etc/strongswan.conf; exec sleep 600',
            "purevpn-probe", str(config_root / "swanctl"),
            str(config_root / "strongswan.conf"),
        ]
        namespace = subprocess.Popen(namespace_command, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True)
        # The subprocess may still be between exec() and unshare(). Do not let
        # slirp, ip, nft or swanctl run until both private namespaces are proven.
        own_net = os.stat('/proc/self/ns/net').st_ino
        own_mount = os.stat('/proc/self/ns/mnt').st_ino
        own_run = os.stat('/run')
        anchor = Path(f'/proc/{namespace.pid}')
        namespace_deadline = min(deadline, time.monotonic() + 5)
        while time.monotonic() < namespace_deadline:
            if namespace.poll() is not None:
                raise ProbeError('network_namespace_failed')
            try:
                private_run = (anchor / 'root/run').stat()
                if ((anchor / 'ns/net').stat().st_ino != own_net and
                        (anchor / 'ns/mnt').stat().st_ino != own_mount and
                        (private_run.st_dev, private_run.st_ino) != (own_run.st_dev, own_run.st_ino)):
                    break
            except FileNotFoundError:
                pass
            time.sleep(0.025)
        else:
            raise ProbeError('private_namespace_unverified')
        slirp = subprocess.Popen(["slirp4netns", "--configure", "--disable-host-loopback",
                                 str(namespace.pid), "tap0"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        ready_deadline = min(deadline, time.monotonic() + 5)
        while time.monotonic() < ready_deadline:
            if slirp.poll() is not None or namespace.poll() is not None:
                raise ProbeError("slirp_setup_failed")
            check = _run(["nsenter", "--target", str(namespace.pid), "--net", "--",
                          "ip", "-4", "address", "show", "dev", "tap0"],
                         deadline, check=False)
            if check.returncode == 0 and "10.0.2.100" in check.stdout:
                break
            time.sleep(min(0.1, _remaining(deadline)))
        else:
            raise ProbeError("slirp_setup_timeout")

        service_addresses = {}
        for url in (GEO_URL, *(SERVICE_URLS[service] for service in services)):
            host = _service_host(url)
            if host not in service_addresses:
                service_addresses[host] = _resolve_public_a(host)
        # Apply a fail-closed namespace firewall before starting IKE. Underlay
        # traffic can reach only this public peer's IKE ports; HTTPS can leave
        # only over the XFRM interface to pinned public service addresses.
        web_ips = sorted(set(service_addresses.values()))
        set_literal = ", ".join(web_ips)
        nft_script = f'''add table inet purevpn_probe
add chain inet purevpn_probe output {{ type filter hook output priority 0; policy drop; }}
add chain inet purevpn_probe input {{ type filter hook input priority 0; policy drop; }}
add rule inet purevpn_probe output oifname "lo" accept
add rule inet purevpn_probe output oifname "tap0" ip daddr {peer_ip} udp dport {{ 500, 4500 }} accept
add rule inet purevpn_probe output oifname "tap0" ip daddr {peer_ip} ip protocol esp accept
add rule inet purevpn_probe output oifname "xfrm-probe" ip daddr {{ {set_literal} }} tcp dport 443 accept
add rule inet purevpn_probe input iifname "lo" accept
add rule inet purevpn_probe input ct state established,related accept
'''
        # Ensure the IKE outer packets bypass the later full-tunnel route.
        for command in (
            ["ip", "-4", "route", "replace", peer_ip + "/32", "via", "10.0.2.2", "dev", "tap0"],
            ["ip", "link", "add", "xfrm-probe", "type", "xfrm", "dev", "tap0",
             "if_id", str(XFRM_IF_ID)],
            ["ip", "link", "set", "xfrm-probe", "mtu", "1280", "up"],
        ):
            _run(["nsenter", "--target", str(namespace.pid), "--net", "--", *command], deadline)
        _run(["nsenter", "--target", str(namespace.pid), "--net", "--", "nft", "-f", "-"],
             deadline, input_text=nft_script)

        charon = subprocess.Popen(
            ["nsenter", "--target", str(namespace.pid), "--mount", "--net", "--",
             "env", "-u", "STRONGSWAN_CONF", "/usr/lib/ipsec/charon"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        socket_path = Path(f"/proc/{namespace.pid}/root/run/charon.vici")
        socket_deadline = min(deadline, time.monotonic() + 5)
        while time.monotonic() < socket_deadline:
            if charon.poll() is not None:
                raise ProbeError("isolated_charon_failed")
            if socket_path.is_socket():
                break
            time.sleep(min(0.05, _remaining(deadline)))
        else:
            raise ProbeError("isolated_charon_start_timeout")

        _swanctl(namespace.pid, deadline, "--load-all", "--noprompt")
        _swanctl(namespace.pid, deadline, "--initiate", "--child", "candidate",
                 "--timeout", str(max(1, int(min(20, _remaining(deadline))))))
        sas = ""
        sa_deadline = min(deadline, time.monotonic() + 20)
        while time.monotonic() < sa_deadline:
            check = _swanctl(namespace.pid, deadline, "--list-sas", check=False)
            sas = check.stdout
            if check.returncode == 0 and _has_installed_candidate(sas):
                break
            time.sleep(min(0.25, _remaining(deadline)))
        else:
            raise ProbeError("ike_child_not_installed")

        vip_match = re.search(r"\blocal\s+(\d+\.\d+\.\d+\.\d+)/32", sas)
        if not vip_match:
            raise ProbeError("ike_vip_missing")
        vip = vip_match.group(1)
        ipaddress.IPv4Address(vip)  # VIP is private by design; it is not an exit IP.
        _run(["nsenter", "--target", str(namespace.pid), "--net", "--",
              "ip", "-4", "route", "replace", "default", "dev", "xfrm-probe",
              "src", vip], deadline)

        result = verify_services(
            lambda url: _curl_fetch(url, service_addresses, deadline, namespace.pid),
            name, services)
        result["peer_ip"] = peer_ip
        return result
    finally:
        _kill(charon)
        _kill(slirp)
        _kill(namespace)
        shutil.rmtree(config_root, ignore_errors=True)


def probe(hostname: str, profile: Any, services: Any, username: str,
          password: str, remote_id: str, *, budget: float = 90) -> dict[str, Any]:
    """Connect to one catalog endpoint in a disposable namespace and measure it.

    CN profiles use geo-only verification and pass only for a reported mainland
    China IPv4 exit. AI profiles pass only when every selected service responds
    with its service-specific success marker. No service or endpoint is applied.
    """
    started = time.monotonic()
    name = None
    normalized_host = hostname if isinstance(hostname, str) else ""
    peer_ip = None
    attempts: list[dict[str, Any]] = []
    try:
        if not hasattr(os, "geteuid") or os.name != "posix" or os.uname().sysname != "Linux":
            raise ProbeError("linux_required")
        if os.geteuid() != 0:
            raise ProbeError("root_required")
        name = _profile_name(profile)
        normalized_host = _validate_host(hostname)
        chosen = _checked_services(name, services)
        for value in (username, password, remote_id):
            if not isinstance(value, str) or not value or any(ord(ch) < 32 for ch in value):
                raise ProbeError("invalid_credential_or_identity")
        if isinstance(budget, bool) or not isinstance(budget, (int, float)) or budget < 5:
            raise ProbeError("invalid_budget")
        deadline = started + min(float(budget), 180.0)
        attempts.append({"phase": "ike", "hostname": normalized_host})
        result = _probe_linux(normalized_host, name, chosen, username, password,
                              remote_id, deadline)
        peer_ip = result.get("peer_ip")
        attempts.extend(result.get("attempts", []))
        return {
            "hostname": normalized_host, "passed": bool(result.get("passed")),
            "country": result.get("country"), "exit_ip": result.get("exit_ip"),
            "successes": result.get("successes", []), "attempts": attempts,
            "latency_ms": result.get("latency_ms", int((time.monotonic() - started) * 1000)),
            "reason": result.get("reason", "probe_failed"), "peer_ip": peer_ip,
        }
    except ProbeError as exc:
        return {
            "hostname": normalized_host, "passed": False,
            "country": None, "exit_ip": None, "successes": [],
            "attempts": attempts, "latency_ms": int((time.monotonic() - started) * 1000),
            "reason": exc.reason, "peer_ip": peer_ip,
        }
    except (OSError, ValueError, TypeError):
        return {
            "hostname": normalized_host, "passed": False,
            "country": None, "exit_ip": None, "successes": [],
            "attempts": attempts, "latency_ms": int((time.monotonic() - started) * 1000),
            "reason": "probe_failed", "peer_ip": peer_ip,
        }
