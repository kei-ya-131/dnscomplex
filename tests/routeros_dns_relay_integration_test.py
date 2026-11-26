from pathlib import Path
import re
import subprocess
import tempfile
import unittest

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


if __name__ == '__main__':
    unittest.main()
