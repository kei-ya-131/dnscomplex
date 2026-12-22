"""DNS-over-TCP intermediate hop between AdGuard Home and sing-box."""

import asyncio
import ipaddress
import socket
import struct
import time

import dns.asyncquery
import dns.message
import dns.rdatatype as rt
import dns.rcode
import dns.flags

from policy import match


def classify(query, rules):
    if len(query.question) != 1:
        raise ValueError("invalid question")
    question = query.question[0]
    host = question.name.to_text(omit_final_dot=True).lower()
    return host, match(rules, host), question.rdtype


def public_answers(response):
    allowed = {response.question[0].name}
    for _ in range(16):
        targets = {
            r.target
            for rr in response.answer
            if rr.rdtype == rt.CNAME and rr.name in allowed
            for r in rr
        }
        if targets <= allowed:
            break
        allowed.update(targets)
    result = {}
    for rr in response.answer:
        if rr.rdtype == rt.A and rr.name in allowed:
            for rec in rr:
                ip = ipaddress.IPv4Address(rec.address)
                if not ip.is_global or ip.is_multicast:
                    raise ValueError("private answer refused")
                result[str(ip)] = max(300, rr.ttl + 120)
    return result


async def read_frame(reader):
    (size,) = struct.unpack("!H", await reader.readexactly(2))
    if size < 12:
        raise ValueError("short DNS packet")
    return await reader.readexactly(size)


async def forward(wire):
    sock = socket.socket()
    sock.setblocking(False)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x4D02)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", 1053))
        reader, writer = await asyncio.open_connection(sock=sock)
        try:
            writer.write(struct.pack("!H", len(wire)) + wire)
            await writer.drain()
            return await read_frame(reader)
        finally:
            writer.close()
    finally:
        sock.close()


async def answer(wire, engine):
    q = dns.message.from_wire(wire)
    basic = dns.message.make_response(q)
    basic.flags |= dns.flags.RA
    try:
        host, key, kind = classify(q, engine.cfg["rules"])
        if key is None:
            return await forward(wire)
        if kind != rt.A:
            return basic.to_wire()
        resp = await dns.asyncquery.udp(q, "127.0.0.1", port=6053, timeout=5)
        if resp.flags & dns.flags.TC:
            raise ValueError("truncated upstream")
        entries = public_answers(resp)
        if entries:
            await engine.record(host, key, entries)
        resp.additional.clear()
        resp.answer[:] = [r for r in resp.answer if r.rdtype in (rt.A, rt.CNAME)]
        return resp.to_wire()
    except Exception:
        basic.set_rcode(dns.rcode.SERVFAIL)
        return basic.to_wire()


async def client(reader, writer, engine):
    try:
        for _ in range(512):
            wire = await asyncio.wait_for(read_frame(reader), 35)
            data = await asyncio.wait_for(answer(wire, engine), 9)
            writer.write(struct.pack("!H", len(data)) + data)
            await writer.drain()
    except (EOFError, ValueError, TimeoutError, OSError, dns.exception.DNSException):
        pass
    finally:
        writer.close()
