#!/usr/bin/env python3
"""Bounded, read-only DNS and HTTPS probes for a configured LAN client."""

import argparse
import datetime
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit


MAX_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 65536
MAX_DOMAIN_LENGTH = 253


class ProbeInputError(ValueError):
    pass


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _validate_domain(value):
    if not isinstance(value, str) or not value or len(value) > MAX_DOMAIN_LENGTH or any(c.isspace() for c in value):
        raise ProbeInputError("invalid_domain")
    value = value.rstrip(".")
    try:
        ascii_name = value.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise ProbeInputError("invalid_domain") from None
    if not ascii_name or any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                             or any(not (c.isascii() and (c.isalnum() or c == "-")) for c in label)
                             for label in ascii_name.split(".")):
        raise ProbeInputError("invalid_domain")
    return ascii_name


def _resolver(value):
    if not isinstance(value, str) or not value:
        raise ProbeInputError("invalid_resolver")
    host, port = value, 53
    if value.startswith("["):
        close = value.find("]")
        if close < 0:
            raise ProbeInputError("invalid_resolver")
        host = value[1:close]
        suffix = value[close + 1:]
        if suffix:
            if not suffix.startswith(":"):
                raise ProbeInputError("invalid_resolver")
            try:
                port = int(suffix[1:])
            except ValueError:
                raise ProbeInputError("invalid_resolver") from None
    elif value.count(":") == 1:
        host, raw_port = value.rsplit(":", 1)
        try:
            port = int(raw_port)
        except ValueError:
            raise ProbeInputError("invalid_resolver") from None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ProbeInputError("resolver_must_be_ip") from None
    if not 1 <= port <= 65535:
        raise ProbeInputError("invalid_resolver")
    return str(address), port, address.version


def _https_target(value):
    try:
        parsed = urlsplit(value)
        port = parsed.port if parsed.port is not None else 443
        host = parsed.hostname
    except (ValueError, AttributeError):
        raise ProbeInputError("invalid_https_url") from None
    if (parsed.scheme != "https" or not host or parsed.username is not None or parsed.password is not None or
            parsed.fragment or not 1 <= port <= 65535):
        raise ProbeInputError("invalid_https_url")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        host = _validate_domain(host)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return host, port, path


def _skip_dns_name(message, offset):
    position = offset
    next_offset = None
    visited = set()
    while True:
        if position >= len(message) or position in visited:
            raise ValueError
        visited.add(position)
        size = message[position]
        if size & 0xc0 == 0xc0:
            if position + 1 >= len(message):
                raise ValueError
            pointer = ((size & 0x3f) << 8) | message[position + 1]
            if pointer >= len(message):
                raise ValueError
            if next_offset is None:
                next_offset = position + 2
            position = pointer
            continue
        if size & 0xc0 or size > 63 or position + 1 + size > len(message):
            raise ValueError
        position += 1 + size
        if size == 0:
            return next_offset if next_offset is not None else position


def _ede_info_codes(message, offset, section_counts):
    """Return EDE info codes from bounded OPT options; intentionally discard text."""
    if len(message) > 4096 or sum(section_counts) > 512:
        return []
    codes = []
    try:
        for section_index, count in enumerate(section_counts):
            for _ in range(count):
                offset = _skip_dns_name(message, offset)
                if offset + 10 > len(message):
                    raise ValueError
                record_type = int.from_bytes(message[offset:offset + 2], "big")
                size = int.from_bytes(message[offset + 8:offset + 10], "big")
                offset += 10
                end = offset + size
                if end > len(message):
                    raise ValueError
                if section_index == 2 and record_type == 41:
                    while offset < end:
                        if offset + 4 > end:
                            raise ValueError
                        option_code = int.from_bytes(message[offset:offset + 2], "big")
                        option_size = int.from_bytes(message[offset + 2:offset + 4], "big")
                        offset += 4
                        if offset + option_size > end:
                            raise ValueError
                        if option_code == 15 and option_size >= 2:
                            info_code = int.from_bytes(message[offset:offset + 2], "big")
                            if info_code not in codes:
                                codes.append(info_code)
                        offset += option_size
                offset = end
    except (IndexError, ValueError):
        return []
    return codes


def _dns_query(domain, qtype, resolver, deadline):
    host, port, family = resolver
    txid = secrets.randbelow(65536)
    qname = b"".join(bytes((len(label),)) + label.encode("ascii") for label in domain.split(".")) + b"\0"
    opt = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
    packet = (txid.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01" +
              qname + qtype.to_bytes(2, "big") + b"\x00\x01" + opt)
    sock = socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        sock.sendto(packet, (host, port))
        response, source = sock.recvfrom(4096)
    finally:
        sock.close()
    if source[1] != port or ipaddress.ip_address(source[0]) != ipaddress.ip_address(host):
        return {"status": "failure", "reason": "unexpected_responder", "addresses": [], "ede_info_codes": []}
    if (len(response) < 12 or int.from_bytes(response[:2], "big") != txid or
            not response[2] & 0x80 or response[2] & 0x7a):
        return {"status": "failure", "reason": "invalid_response", "addresses": [], "ede_info_codes": []}
    rcode = response[3] & 0x0f
    qdcount = int.from_bytes(response[4:6], "big")
    ancount = int.from_bytes(response[6:8], "big")
    nscount = int.from_bytes(response[8:10], "big")
    arcount = int.from_bytes(response[10:12], "big")
    if qdcount != 1 or ancount + nscount + arcount > 512:
        return {"status": "failure", "reason": "invalid_response", "addresses": [], "ede_info_codes": []}
    offset = 12
    try:
        labels = []
        while response[offset]:
            size = response[offset]
            if size & 0xc0 or size > 63 or offset + size >= len(response):
                raise ValueError
            labels.append(response[offset + 1:offset + 1 + size].lower())
            offset += size + 1
        offset += 1
        if (tuple(labels) != tuple(label.encode("ascii") for label in domain.split(".")) or
                offset + 4 > len(response) or int.from_bytes(response[offset:offset + 2], "big") != qtype or
                int.from_bytes(response[offset + 2:offset + 4], "big") != 1):
            raise ValueError
        offset += 4
        records_offset = offset
        ede_codes = _ede_info_codes(response, records_offset, (ancount, nscount, arcount))
        if rcode:
            return {"status": "failure", "reason": "dns_error", "rcode": rcode,
                    "addresses": [], "ede_info_codes": ede_codes}
        addresses = []
        for _ in range(min(ancount, 256)):
            if offset >= len(response):
                raise ValueError
            if response[offset] & 0xc0 == 0xc0:
                offset += 2
            else:
                while response[offset]:
                    offset += response[offset] + 1
                offset += 1
            if offset + 10 > len(response):
                raise ValueError
            atype = int.from_bytes(response[offset:offset + 2], "big")
            size = int.from_bytes(response[offset + 8:offset + 10], "big")
            offset += 10
            if offset + size > len(response):
                raise ValueError
            raw = response[offset:offset + size]
            offset += size
            if atype == qtype and size == (4 if qtype == 1 else 16):
                addresses.append(str(ipaddress.ip_address(raw)))
    except (IndexError, ValueError):
        return {"status": "failure", "reason": "invalid_response", "addresses": [], "ede_info_codes": []}
    if not addresses:
        return {"status": "failure", "reason": "no_answer", "addresses": [], "ede_info_codes": ede_codes}
    return {"status": "success", "reason": None, "addresses": addresses, "ede_info_codes": ede_codes}


def _https_probe(target, ca_file, deadline, addresses):
    host, port, path = target
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    context = ssl.create_default_context(cafile=ca_file)

    class PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            error = None
            for address in addresses:
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    raise TimeoutError
                family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
                raw = socket.socket(family, socket.SOCK_STREAM)
                raw.settimeout(remaining_time)
                try:
                    raw.connect((address, port))
                    self.sock = context.wrap_socket(raw, server_hostname=host)
                    return
                except OSError as exc:
                    raw.close()
                    error = exc
            if error:
                raise error
            raise OSError("no_resolved_address")

    conn = PinnedHTTPSConnection(host, port, timeout=remaining, context=context)
    try:
        conn.request("GET", path, headers={"Accept": "application/json", "Connection": "close"})
        response = conn.getresponse()
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            return {"status": "failure", "reason": "response_too_large", "http_status": response.status}
        if response.status < 200 or response.status >= 300:
            return {"status": "failure", "reason": "http_error", "http_status": response.status}
        return {"status": "success", "reason": None, "http_status": response.status, "body": body}
    finally:
        conn.close()


def _https_addresses(host, resolver, deadline):
    try:
        return [str(ipaddress.ip_address(host))], {"status": "success", "reason": None}
    except ValueError:
        pass
    records = {}
    addresses = []
    for qtype, label in ((1, "A"), (28, "AAAA")):
        try:
            records[label] = _dns_query(_validate_domain(host), qtype, resolver, deadline)
        except (OSError, TimeoutError):
            records[label] = {"status": "failure", "reason": "probe_failed", "addresses": [],
                              "ede_info_codes": []}
        addresses.extend(records[label].get("addresses", []))
    return list(dict.fromkeys(addresses)), records


def sample(*, identity, resolver, domain, https_url, timeout=5.0, ca_file=None):
    if not isinstance(identity, str) or not identity or len(identity) > 128 or any(
            not (c.isascii() and (c.isalnum() or c in "._:-")) for c in identity):
        raise ProbeInputError("invalid_source_identity")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= MAX_TIMEOUT:
        raise ProbeInputError("timeout_out_of_range")
    parsed_resolver = _resolver(resolver)
    normalized_domain = _validate_domain(domain)
    target = _https_target(https_url)
    sampled_at = _utc_now()
    started = time.monotonic()
    deadline = started + timeout
    result = {
        "schema_version": 1,
        "source_identity": identity,
        "sampled_at": sampled_at,
        "timeout_seconds": float(timeout),
        "elapsed_seconds": 0.0,
        "deadline_exceeded": False,
        "dns": {},
        "https": {"status": "unknown", "reason": "not_attempted"},
        "egress": {"status": "unknown", "ip": None},
    }
    for qtype, label in ((1, "A"), (28, "AAAA")):
        try:
            result["dns"][label] = _dns_query(normalized_domain, qtype, parsed_resolver, deadline)
        except (OSError, TimeoutError):
            result["dns"][label] = {"status": "failure", "reason": "probe_failed", "addresses": [],
                                    "ede_info_codes": []}
    addresses, target_dns = _https_addresses(target[0], parsed_resolver, deadline)
    result["https"]["target_dns"] = target_dns
    try:
        if not addresses:
            raise OSError("target_resolution_failed")
        reply = _https_probe(target, ca_file, deadline, addresses)
        result["https"].update({key: value for key, value in reply.items() if key != "body"})
        if reply["status"] == "success":
            try:
                payload = json.loads(reply["body"])
                address = ipaddress.ip_address(payload["egress_ip"])
                result["egress"] = {"status": "verified", "ip": str(address), "evidence": "https_response"}
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                pass
    except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException):
        result["https"] = {"status": "failure", "reason": "probe_failed"}
    result["elapsed_seconds"] = round(max(0.0, time.monotonic() - started), 3)
    result["deadline_exceeded"] = time.monotonic() > deadline
    if result["deadline_exceeded"]:
        result["egress"] = {"status": "unknown", "ip": None}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", required=True, help="configured LAN client identity; no secrets")
    parser.add_argument("--resolver", required=True, help="explicit resolver IP, optionally IP:port")
    parser.add_argument("--domain", required=True, help="domain queried for A and AAAA")
    parser.add_argument("--https-url", required=True, help="explicit HTTPS probe URL")
    parser.add_argument("--ca-file", help="optional CA bundle for a private probe service")
    parser.add_argument("--timeout", type=float, default=5.0, help="total sample deadline, 0.1 to 5 seconds")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(sample(identity=args.identity, resolver=args.resolver, domain=args.domain,
                                https_url=args.https_url, timeout=args.timeout, ca_file=args.ca_file),
                         ensure_ascii=False, sort_keys=True))
        return 0
    except ProbeInputError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
