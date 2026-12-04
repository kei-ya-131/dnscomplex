import importlib.util
import ipaddress
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("lan_path_probe", ROOT / "tools/lan_path_probe.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


def dns_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


class DnsFixture:
    def __init__(self, fail_types=(), silent=False, ede_info_code=None):
        self.fail_types = set(fail_types)
        self.silent = silent
        self.ede_info_code = ede_info_code
        self.query_had_opt = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(4096)
            except OSError:
                return
            if self.silent:
                continue
            txid, flags, qd, _, _, arcount = __import__("struct").unpack_from("!HHHHHH", data)
            self.query_had_opt = arcount == 1 and data.endswith(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00")
            end = 12
            while data[end]:
                end += data[end] + 1
            end += 1
            qtype = int.from_bytes(data[end:end + 2], "big")
            question_end = end + 4
            question = data[12:question_end]
            labels, position = [], 12
            while data[position]:
                width = data[position]
                labels.append(data[position + 1:position + 1 + width].decode().lower())
                position += width + 1
            query_name = ".".join(labels)
            if qtype in self.fail_types or (query_name == "localhost" and qtype == 28):
                ede = self._ede_record()
                response = __import__("struct").pack("!HHHHHH", txid, 0x8183, qd, 0, 0, int(bool(ede))) + question + ede
            else:
                address = ("127.0.0.1" if query_name == "localhost" else
                           "203.0.113.9" if qtype == 1 else "2001:db8::9")
                addr = ipaddress.ip_address(address).packed
                answer = b"\xc0\x0c" + __import__("struct").pack("!HHIH", qtype, 1, 30, len(addr)) + addr
                ede = self._ede_record()
                response = __import__("struct").pack("!HHHHHH", txid, 0x8180, qd, 1, 0, int(bool(ede))) + question + answer + ede
            self.sock.sendto(response, peer)

    def _ede_record(self):
        if self.ede_info_code is None:
            return b""
        option = __import__("struct").pack("!HHH", 15, 8, self.ede_info_code) + b"secret"
        return b"\0" + __import__("struct").pack("!HHIH", 41, 1232, 0, len(option)) + option

    def close(self):
        self.sock.close()
        self.thread.join(timeout=1)


class HttpsFixture:
    def __init__(self, body):
        self.temp = tempfile.TemporaryDirectory()
        self.cert = Path(self.temp.name) / "cert.pem"
        self.key = Path(self.temp.name) / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", str(self.key), "-out", str(self.cert), "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.body = body
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            raw, _ = self.sock.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.cert, self.key)
            with context.wrap_socket(raw, server_side=True) as conn:
                conn.recv(8192)
                data = self.body.encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                             str(len(data)).encode() + b"\r\nConnection: close\r\n\r\n" + data)
        except (OSError, ssl.SSLError):
            pass

    def close(self):
        self.sock.close()
        self.thread.join(timeout=1)
        self.temp.cleanup()


class LanPathProbeTest(unittest.TestCase):
    def setUp(self):
        self.dns = DnsFixture()
        self.https = HttpsFixture('{"egress_ip":"198.51.100.22"}')

    def tearDown(self):
        self.dns.close()
        self.https.close()

    def test_probe_reports_dns_https_and_only_response_verified_egress(self):
        result = probe.sample(
            identity="lan-test-client-1", resolver=f"127.0.0.1:{self.dns.port}",
            domain="fixture.test", https_url=f"https://localhost:{self.https.port}/probe",
            ca_file=str(self.https.cert), timeout=2,
        )
        self.assertEqual(result["source_identity"], "lan-test-client-1")
        self.assertTrue(result["sampled_at"].endswith("Z"))
        self.assertEqual(result["dns"]["A"]["status"], "success")
        self.assertEqual(result["dns"]["AAAA"]["status"], "success")
        self.assertEqual(result["https"]["status"], "success")
        self.assertEqual(result["egress"]["status"], "verified")
        self.assertEqual(result["egress"]["ip"], "198.51.100.22")
        self.assertLessEqual(result["elapsed_seconds"], result["timeout_seconds"] + 0.1)
        self.assertNotIn("secret", json.dumps(result).lower())

    def test_uses_edns_and_reports_only_extended_dns_error_info_code(self):
        self.dns.close()
        self.dns = DnsFixture(ede_info_code=3)
        result = probe.sample(
            identity="ede-test", resolver=f"127.0.0.1:{self.dns.port}", domain="fixture.test",
            https_url=f"https://localhost:{self.https.port}/probe", ca_file=str(self.https.cert), timeout=2,
        )
        self.assertTrue(self.dns.query_had_opt)
        self.assertEqual(result["dns"]["A"]["ede_info_codes"], [3])
        self.assertEqual(result["dns"]["AAAA"]["ede_info_codes"], [3])
        self.assertNotIn("secret", json.dumps(result).lower())

    def test_absent_ede_has_empty_info_code_list(self):
        result = probe.sample(
            identity="no-ede", resolver=f"127.0.0.1:{self.dns.port}", domain="fixture.test",
            https_url=f"https://localhost:{self.https.port}/probe", ca_file=str(self.https.cert), timeout=2,
        )
        self.assertEqual(result["dns"]["A"]["ede_info_codes"], [])

    def test_ede_info_code_is_preserved_on_dns_error(self):
        self.dns.close()
        self.dns = DnsFixture(fail_types=(1,), ede_info_code=15)
        result = probe.sample(
            identity="ede-error", resolver=f"127.0.0.1:{self.dns.port}", domain="fixture.test",
            https_url=f"https://localhost:{self.https.port}/probe", ca_file=str(self.https.cert), timeout=2,
        )
        self.assertEqual(result["dns"]["A"]["status"], "failure")
        self.assertEqual(result["dns"]["A"]["ede_info_codes"], [15])
        self.assertNotIn("secret", json.dumps(result).lower())

    def test_missing_egress_evidence_stays_unknown(self):
        self.https.close()
        self.https = HttpsFixture('{"ok":true}')
        result = probe.sample(
            identity="client", resolver=f"127.0.0.1:{self.dns.port}", domain="fixture.test",
            https_url=f"https://localhost:{self.https.port}/probe", ca_file=str(self.https.cert), timeout=2,
        )
        self.assertEqual(result["https"]["status"], "success")
        self.assertEqual(result["egress"]["status"], "unknown")
        self.assertIsNone(result["egress"]["ip"])

    def test_cli_rejects_secret_bearing_url_before_emitting_probe_data(self):
        with self.assertRaises(probe.ProbeInputError):
            probe.sample(identity="client", resolver="127.0.0.1:53", domain="fixture.test",
                         https_url="https://user:password@localhost/probe", timeout=1)

    def test_cli_emits_one_json_record(self):
        run = subprocess.run([
            sys.executable, str(ROOT / "tools/lan_path_probe.py"),
            "--identity", "cli-test", "--resolver", f"127.0.0.1:{self.dns.port}",
            "--domain", "fixture.test", "--https-url", f"https://localhost:{self.https.port}/probe",
            "--ca-file", str(self.https.cert), "--timeout", "2",
        ], check=True, capture_output=True, text=True)
        result = json.loads(run.stdout)
        self.assertEqual(result["source_identity"], "cli-test")
        self.assertEqual(result["https"]["status"], "success")
        self.assertEqual(result["egress"]["ip"], "198.51.100.22")
        self.assertEqual(run.stderr, "")

    def test_dns_failure_and_https_failure_are_not_reported_healthy(self):
        self.dns.close()
        self.dns = DnsFixture(fail_types=(28,))
        result = probe.sample(
            identity="client", resolver=f"127.0.0.1:{self.dns.port}", domain="fixture.test",
            https_url="https://localhost:1/probe", ca_file="/missing/ca.pem", timeout=0.5,
        )
        self.assertEqual(result["dns"]["A"]["status"], "success")
        self.assertEqual(result["dns"]["AAAA"]["status"], "failure")
        self.assertEqual(result["https"]["status"], "failure")
        self.assertEqual(result["egress"]["status"], "unknown")

    def test_dns_and_https_share_one_total_deadline(self):
        self.dns.close()
        self.dns = DnsFixture(silent=True)
        started = __import__("time").monotonic()
        result = probe.sample(
            identity="client", resolver=f"127.0.0.1:{self.dns.port}", domain="fixture.test",
            https_url=f"https://localhost:{self.https.port}/probe", ca_file=str(self.https.cert), timeout=0.3,
        )
        elapsed = __import__("time").monotonic() - started
        self.assertLess(elapsed, 0.45)
        self.assertTrue(result["deadline_exceeded"])
        self.assertEqual(result["https"]["reason"], "probe_failed")
        self.assertEqual(result["egress"]["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
