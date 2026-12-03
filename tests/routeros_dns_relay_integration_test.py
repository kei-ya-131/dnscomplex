import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class IntegrationTest(unittest.TestCase):
    def test_installer_embeds_the_same_relay_as_the_source(self):
        installer = (ROOT / 'install.sh').read_text()
        embedded = re.search(r"^routeros_dns_relay_source\(\) \{\n  cat <<'PY_ROUTEROS_DNS_RELAY'\n(.*?)^PY_ROUTEROS_DNS_RELAY$", installer, re.M | re.S)
        self.assertIsNotNone(embedded, 'standalone installer must carry the relay')
        self.assertEqual(embedded[1], (ROOT / 'tools/dns_failover_relay.py').read_text())
        self.assertIn('routeros_dns_relay_source | write_file /usr/local/lib/dnscomplex-routeros/dns-relay.py', installer)


    def test_standalone_renders_paired_overlay_with_distinct_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            a = Path(directory) / 'a'
            b = Path(directory) / 'b'
            for output in (a, b):
                subprocess.run([
                    'bash', str(ROOT / 'install.sh'), '--routeros-dns-relay',
                    'render-routeros', '--router', '192.0.2.1', '--client', '192.0.2.33',
                    '--mac', '02:00:00:00:00:33', '--interface', 'lan',
                    '--ingress', '192.0.2.10:1053', '--health-port', '18080',
                    '--trial-seconds', '30', '--output', str(output),
                ], check=True)
            first, second = [(out / 'install.rsc').read_text() for out in (a, b)]
            owner = re.search(r'name="dc-dns-import-([0-9a-f]{24})"', first)[1]
            self.assertNotIn(owner, second)
            self.assertIn(owner, (a / 'remove.rsc').read_text())
            self.assertNotIn(owner, (b / 'remove.rsc').read_text())
            self.assertIn('src-mac-address=02:00:00:00:00:33', first)
            self.assertIn('($started + 30s)', first)
            self.assertIn(r'[\$sample] != \$ready', first)
            self.assertNotIn('/ip dns set', first)
            self.assertNotIn('/ip dhcp-server', first)

    def test_paired_overlay_limits_https_to_approved_destinations(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "rsc"
            command = [
                "bash", str(ROOT / "install.sh"), "--routeros-dns-relay", "render-routeros",
                "--router", "192.0.2.1", "--client", "192.0.2.33", "--mac",
                "02:00:00:00:00:33", "--interface", "lan", "--ingress",
                "192.0.2.10:1053", "--health-port", "18080", "--trial-seconds", "30",
                "--https", "203.0.113.61:15443", "--https-primary-source", "192.0.2.10",
                "--https-backup-source", "192.0.2.11", "--output", str(output),
            ]
            subprocess.run(command, check=True)
            rendered = (output / "install.rsc").read_text()
            https_nat = [line for line in rendered.splitlines()
                         if "chain=dstnat" in line and "to-ports=15443" in line]
            self.assertEqual(len(https_nat), 1)
            for condition in ("src-address=192.0.2.33", "src-mac-address=02:00:00:00:00:33",
                              "dst-address=203.0.113.61", "dst-address-list=dnscomplex-maintenance-default",
                              "dst-port=443", "protocol=tcp", "disabled=yes"):
                self.assertIn(condition, https_nat[0])
            self.assertIn("src-address=192.0.2.10 dst-address=203.0.113.61", rendered)
            self.assertIn("src-address=192.0.2.11 dst-address=203.0.113.61", rendered)
            self.assertIn("new-routing-mark=dnscomplex-observed", rendered)
            self.assertIn('find where list="dnscomplex-observed-clients" '
                          'and address=192.0.2.33 and disabled=no', rendered)
            remove = (output / "remove.rsc").read_text()
            owner = re.search(r'name="dc-dns-import-([0-9a-f]{24})"', rendered)[1]
            for table in ("nat", "mangle"):
                self.assertIn(f'/ip firewall {table} remove [/ip firewall {table} find '
                              f'where comment~"^dc-dns-192-0-2-33-{owner}-"]', remove)
            self.assertNotIn("/ip dns set", rendered)
            self.assertNotIn("/ip dhcp-server", rendered)
            command[command.index("203.0.113.61:15443")] = "224.1.2.3:15443"
            rejected = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("dedicated unicast IPv4 destination", rejected.stderr)

    def test_dns_ingress_and_https_have_independent_health_and_redirects(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "rsc"
            command = [
                "bash", str(ROOT / "install.sh"), "--routeros-dns-relay", "render-routeros",
                "--router", "192.0.2.1", "--client", "192.0.2.33", "--mac",
                "02:00:00:00:00:33", "--interface", "lan", "--ingress",
                "192.0.2.10:1053", "--health-port", "18080", "--trial-seconds", "30",
                "--dns-ingress", "192.0.2.20:2053", "--dns-health-port", "28080",
                "--https", "203.0.113.61:15443", "--https-primary-source", "192.0.2.10",
                "--https-backup-source", "192.0.2.11", "--output", str(output),
            ]
            subprocess.run(command, check=True)
            rendered = (output / "install.rsc").read_text()
            for protocol in ("udp", "tcp"):
                self.assertIn(
                    f"protocol={protocol} dst-port=53 action=dst-nat to-addresses=192.0.2.20 to-ports=2053",
                    rendered,
                )
            self.assertIn("http://192.0.2.20:28080/healthz", rendered)
            self.assertIn("http://192.0.2.10:18080/healthz", rendered)
            self.assertIn("to-addresses=192.0.2.10 to-ports=15443", rendered)
            self.assertIn("name=\"dc-dns-192-0-2-33-dns\"", rendered)
            self.assertIn("dst-dns-", rendered)
            self.assertIn("dst-https-", rendered)
            remove = (output / "remove.rsc").read_text()
            self.assertIn("dc-dns-192-0-2-33-dns", remove)
            self.assertNotIn("/ip dns set", rendered)
            command[command.index("192.0.2.20:2053")] = "192.0.2.10:2053"
            rejected = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("distinct DNS ingress", rejected.stderr)

    def test_virtual_dns_keeps_client_transactions_at_routeros(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            command = [
                "bash", str(ROOT / "install.sh"), "--routeros-dns-relay", "render-routeros",
                "--router", "192.0.2.1", "--client", "192.0.2.33", "--mac",
                "02:00:00:00:00:33", "--interface", "lan", "--ingress",
                "192.0.2.10:1053", "--health-port", "18080", "--trial-seconds", "30",
                "--dns-virtual-ip", "192.0.2.19", "--dns-health-port", "28080",
                "--https", "203.0.113.61:15443", "--https-primary-source", "192.0.2.10",
                "--https-backup-source", "192.0.2.11", "--output", str(output),
            ]
            subprocess.run(command, check=True)
            rendered = (output / "install.rsc").read_text()
            self.assertIn('[:tostr [/ip dns get servers]] != "192.0.2.19"', rendered)
            self.assertIn('http://192.0.2.19:28080/healthz', rendered)
            self.assertIn('[/ip dns get query-server-timeout] != 450ms', rendered)
            self.assertIn('[/ip dns get query-total-timeout] != 1350ms', rendered)
            self.assertNotIn('/ip dns set', rendered)
            for protocol in ("udp", "tcp"):
                match = (f"src-mac-address=02:00:00:00:00:33 dst-address=192.0.2.1 "
                         f"protocol={protocol} dst-port=53 action=accept")
                rules = [line for line in rendered.splitlines() if match in line]
                self.assertEqual(len(rules), 2)
                self.assertTrue(all("-local-" in line and "disabled=yes" not in line for line in rules))
            self.assertIn("to-addresses=192.0.2.10 to-ports=15443", rendered)
            self.assertNotIn("to-addresses=192.0.2.19", rendered)
            self.assertNotIn("dst-dns-", rendered)
            remove = (output / "remove.rsc").read_text()
            owner = re.search(r'name="dc-dns-import-([0-9a-f]{24})"', rendered)[1]
            self.assertIn(f'^dc-dns-192-0-2-33-{owner}-', remove)
            self.assertNotIn("/ip dns set", remove)
            rejected = subprocess.run(command + ["--dns-ingress", "192.0.2.20:1053"],
                                      capture_output=True, text=True)
            self.assertIn("choose either", rejected.stderr)

    def test_managed_vip_requires_complete_peer_configuration(self):
        command = [
            "bash", str(ROOT / "install.sh"), "--routeros-dns-relay", "install",
            "--listen", "192.0.2.19:53", "--allow-peer", "192.0.2.1",
            "--primary", "192.0.2.2:53", "--fallback", "192.0.2.3:53",
            "--floating-listen", "--health-port", "19172", "--vrrp-interface", "eth0",
        ]
        rejected = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("specify all five VRRP options", rejected.stderr)

    def test_managed_vip_install_failure_and_remove_stop_vip_first(self):
        spec = importlib.util.spec_from_file_location(
            "dns_failover_relay", ROOT / "tools/dns_failover_relay.py")
        relay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay)
        args = SimpleNamespace(
            listen=("192.0.2.19", 53), allow_peer="192.0.2.1",
            primary=("192.0.2.2", 53), fallback=("192.0.2.3", 53),
            floating_listen=True, primary_timeout_ms=350, health_port=19172,
            vrrp_interface="eth0", vrrp_local="192.0.2.31", vrrp_peer="192.0.2.32",
            vrrp_id=97, vrrp_priority=200, https=[],
            https_primary_source=None, https_backup_source=None,
        )
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            paths = {}
            for name in ("UNIT", "EXECUTABLE", "VIP_UNIT", "VIP_CONF"):
                paths[name] = Path(directory) / getattr(relay, name).name
                stack.enter_context(patch.object(relay, name, paths[name]))
            stack.enter_context(patch.object(relay.sys, "platform", "linux"))
            stack.enter_context(patch.object(relay.os, "geteuid", return_value=0))
            stack.enter_context(patch.object(relay.os, "access", return_value=True))
            stack.enter_context(patch.object(relay, "validate_vrrp_interface"))
            calls = []
            fail_start = True

            def command(argv, **kwargs):
                calls.append(argv)
                if fail_start and argv == ["systemctl", "enable", "--now", relay.VIP_SERVICE]:
                    raise subprocess.CalledProcessError(1, argv)
                return subprocess.CompletedProcess(argv, 0)

            stack.enter_context(patch.object(relay.subprocess, "run", side_effect=command))
            with self.assertRaises(subprocess.CalledProcessError):
                relay.install_service(args)
            cleanup = [["systemctl", "disable", "--now", service]
                       for service in (relay.VIP_SERVICE, relay.SERVICE)]
            self.assertEqual(calls[-3:], [*cleanup, ["systemctl", "daemon-reload"]])
            self.assertFalse(any(path.exists() for path in paths.values()))

            fail_start = False
            relay.install_service(args)
            self.assertIn("Type=notify", paths["VIP_UNIT"].read_text())
            self.assertIn("192.0.2.19/32 dev eth0", paths["VIP_CONF"].read_text())
            self.assertIn("nopreempt", paths["VIP_CONF"].read_text())
            relay.remove_service(None)
            self.assertEqual(calls[-3:], [*cleanup, ["systemctl", "daemon-reload"]])
            self.assertFalse(any(path.exists() for path in paths.values()))


if __name__ == '__main__':
    unittest.main()
