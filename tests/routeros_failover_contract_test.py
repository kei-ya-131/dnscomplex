#!/usr/bin/env python3
"""Inspect the real dry-run RouterOS artifact, without contacting a router."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class RouterOSRenderer(unittest.TestCase):
    def render(self, secondary):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            settings = (ROOT / 'examples/routeros-policy.config.env').read_text()
            settings = settings.replace('CHANGE_ME_', 'fixture-')
            settings = settings.replace('HA_SECONDARY_IP=\n', f'HA_SECONDARY_IP={secondary}\n')
            if not secondary:
                settings = settings.replace('HA_HEALTH_URL=/healthz\n', 'HA_HEALTH_URL=/readyz\n')
            config = root / 'config.env'
            config.write_text(settings)
            result = subprocess.run(['bash', str(ROOT / 'install.sh'), '--dry-run', '--config', str(config)],
                                    env=dict(os.environ, DNSCOMPLEX_ROOT=str(root / 'root')),
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            return (root / 'root/var/lib/dnscomplex/routeros.rsc').read_text()

    def test_both_probes_observe_a_bounded_endpoint_and_one_script_owns_the_changes(self):
        output = self.render('192.168.50.201')
        probes = [line for line in output.splitlines() if '/tool/netwatch/add ' in line]
        self.assertEqual(len(probes), 2)
        self.assertTrue(all('port=9108' in line and 'timeout=2s' in line and 'type=http-get' in line for line in probes))
        self.assertNotIn('up-script=', '\n'.join(probes))
        self.assertNotIn('down-script=', '\n'.join(probes))
        self.assertIn('name=dnscomplex-ha-reconcile', output)
        self.assertIn('on-event="/system/script/run dnscomplex-ha-reconcile"', output)
        self.assertIn('where script="dnscomplex-ha-reconcile"', output)
        self.assertIn('\n{\n:local lan ', output)
        self.assertIn('\n/system/script/run dnscomplex-ha-reconcile\n}\n', output)
        self.assertRegex(output, r'(?s)if \(\$primaryReady\).*if \(\$secondaryReady\)')
        self.assertIn('to-addresses=$selectedIp', output)
        self.assertIn('/tool/netwatch/disable', output)

    def test_single_mode_has_one_probe_and_separate_guard_for_strict_clients(self):
        output = self.render('')
        probes = [line for line in output.splitlines() if '/tool/netwatch/add ' in line]
        self.assertEqual(len(probes), 1)
        self.assertIn('comment=dnscomplex-primary-health-v2', probes[0])
        self.assertIn('src-address-list=dnscomplex-strict-clients', output)
        self.assertIn('/ipv6/firewall/filter/add ', output)
        self.assertIn('dnscomplex-strict-guard-forward', output)
        self.assertIn(':foreach proto in={"udp";"tcp"} do={\n  :local dnsTag ("dnscomplex-strict-guard-dns-" . $proto)', output)
        self.assertIn('if ($selectedIp = "")', output)
        self.assertIn('dnscomplex-fail-open', output)

    def test_reconcile_checks_the_disabled_property_after_matching_one_probe(self):
        output = self.render('192.168.50.201')
        self.assertIn(
            ':local probe [/tool/netwatch/find where comment=$1]\n'
            '      :if ([:len $probe] != 1) do={ :return false }\n'
            '      :if ([/tool/netwatch/get $probe disabled] != false) do={ :return false }\n'
            '      :return ([/tool/netwatch/get $probe status] = "up")',
            output,
        )

    def test_policy_marks_exclude_the_router_on_install_and_reimport(self):
        output = self.render('192.168.50.201')
        add_rule = next(line for line in output.splitlines() if '/ip/firewall/mangle/add ' in line)
        update_rule = next(line for line in output.splitlines() if '/ip/firewall/mangle/set $markRule ' in line)
        self.assertIn('dst-address-type=!local', add_rule)
        self.assertIn('dst-address-type=!local', update_rule)

    def test_dns_return_nat_is_scoped_and_tracks_the_active_gateway(self):
        output = self.render('192.168.50.201')
        self.assertIn(':local hairpinTag ("dnscomplex-dns-hairpin-" . $suffix . "-" . $proto)', output)
        rules = [line for line in output.splitlines() if '/ip/firewall/nat/add chain=srcnat ' in line]
        self.assertEqual(len(rules), 1)
        for clause in ('out-interface=$lan', 'protocol=$proto', 'src-address=192.168.50.0/24',
                       'src-address-list=$clients', 'dst-address=192.168.50.200',
                       'dst-address-list=dnscomplex-vm', 'dst-port=53', 'action=masquerade', 'disabled=yes'):
            self.assertIn(clause, rules[0])
        self.assertNotIn('connection-nat-state=', output)
        self.assertIn('/ip/firewall/nat/set $hairpin out-interface=$lan src-address=192.168.50.0/24', output)
        self.assertIn('/ip/firewall/nat/disable $dnsReturn', output)
        self.assertIn('/ip/firewall/nat/set $dnsReturn dst-address=$selectedIp disabled=no', output)

    def test_strict_guards_are_enabled_before_reimport_disrupts_routing_or_dns(self):
        output = self.render('192.168.50.201')
        pause_scheduler = output.index('/system/scheduler/disable $entry')
        stop_probes = output.index('/tool/netwatch/disable $entry')
        for guard in ('/ip/firewall/filter/enable $v4Guard', '/ip/firewall/filter/enable $dnsGuard',
                      '/ipv6/firewall/filter/enable $v6Guard', '/ipv6/firewall/filter/enable $dnsGuard'):
            self.assertLess(pause_scheduler, output.index(guard))
            self.assertLess(output.index(guard), stop_probes)


if __name__ == '__main__':
    unittest.main()
