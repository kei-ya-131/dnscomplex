#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import socketserver
import threading
import time
import unittest

RELAY = Path(__file__).resolve().parents[1] / "tools/dns_failover_relay.py"
query = bytes.fromhex("ab1201000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        message, sock = self.request
        reply = self.server.answer(message)
        if reply:
            sock.sendto(reply, self.client_address)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        size = int.from_bytes(self.rfile.read(2), "big")
        reply = self.server.answer(self.rfile.read(size))
        if reply:
            self.wfile.write(len(reply).to_bytes(2, "big") + reply)


class RelayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("relay", RELAY)
        cls.relay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.relay)

    def upstream(self, tcp, *, rcode=0, silent=False):
        server_cls = socketserver.ThreadingTCPServer if tcp else socketserver.ThreadingUDPServer
        server = server_cls(("127.0.0.1", 0), TCP if tcp else UDP)
        server.daemon_threads = True
        seen = []

        def answer(message):
            seen.append(message)
            if silent:
                if tcp:
                    time.sleep(self.relay.QUERY_BUDGET + 0.1)
                return None
            return message[:2] + bytes((0x81, 0x80 | rcode)) + message[4:]

        server.answer = answer
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()

        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(timeout=1)

        self.addCleanup(cleanup)
        return server.server_address, seen

    def test_silent_primary_retries_same_udp_and_tcp_question(self):
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                primary, first = self.upstream(tcp, silent=True)
                fallback, second = self.upstream(tcp)
                started = time.monotonic()
                reply = self.relay.resolve(query, tcp, primary, fallback)
                self.assertLess(time.monotonic() - started, 1.4)
                self.assertEqual(reply, query[:2] + b"\x81\x80" + query[4:])
                self.assertEqual([message[2:] for message in first], [query[2:]])
                self.assertEqual([message[2:] for message in second], [query[2:]])

    def test_primary_refusal_or_negative_answer_does_not_query_fallback(self):
        for tcp in (False, True):
            for rcode in (3, 5):
                with self.subTest(tcp=tcp, rcode=rcode):
                    primary, first = self.upstream(tcp, rcode=rcode)
                    fallback, second = self.upstream(tcp)
                    reply = self.relay.resolve(query, tcp, primary, fallback)
                    self.assertEqual(reply[3] & 15, rcode)
                    self.assertEqual(len(first), 1)
                    self.assertEqual(second, [])

    def test_both_unavailable_share_one_deadline(self):
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                primary, _ = self.upstream(tcp, silent=True)
                fallback, _ = self.upstream(tcp, silent=True)
                started = time.monotonic()
                reply = self.relay.resolve(query, tcp, primary, fallback)
                self.assertLess(time.monotonic() - started, 1.4)
                self.assertEqual(reply[:2], query[:2])
                self.assertEqual(reply[3] & 15, 2)


if __name__ == "__main__":
    unittest.main()
