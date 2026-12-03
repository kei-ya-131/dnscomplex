import importlib.util
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class RouterOSClientFailover(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = pathlib.Path(cls.tmp.name)
        env = dict(os.environ, DNSCOMPLEX_ROOT=str(cls.root))
        config = cls.root / 'config'
        config.write_text((ROOT/'examples/routeros-policy.config.env').read_text())
        subprocess.run(['bash',str(ROOT/'install.sh'),'--dry-run','--config',str(config)],env=env,
                       check=True,stdout=subprocess.DEVNULL)
        cls.helper = cls.root/'usr/local/lib/dnscomplex-routeros/client.py'

    def test_rendered_assets_scope_and_cleanup(self):
        self.assertTrue(self.helper.is_file(), str(self.helper))
        result=self.root/'profile'
        subprocess.run(['python3',str(self.helper),'render','--client','192.168.50.22',
                        '--mac','02:00:00:00:00:22','--rule','one-client','--table','toVM',
                        '--target','203.0.113.7','--host','example.com','--output',str(result)],check=True)
        install=(result/'install.rsc').read_text()
        remove=(result/'remove.rsc').read_text()
        self.assertNotIn('http://192.168.50.200:9108/healthz',install)
        self.assertIn('http://192.168.50.22:19119/client-health',install)
        self.assertIn('src-address=192.168.50.22 src-mac-address=02:00:00:00:00:22',install)
        self.assertIn('src-port=46528-46591',install)
        self.assertIn('place-before=$primary',install)
        self.assertIn('name="dnscomplex-client-health"',remove)
        profile = re.search(r'^:local instance "([0-9a-f]{64})"$', install, re.M)[1]
        self.assertIn(f'and comment="{profile}\"', remove.splitlines()[1])
        self.assertIn('set $primary disabled=no',remove)
        self.assertNotIn('/ip dhcp-server',install+remove)

    def test_https_flow_keeps_the_path_that_handled_its_syn(self):
        result = self.root / 'sticky'
        subprocess.run([
            'python3', str(self.helper), 'render', '--client', '192.168.50.22',
            '--mac', '02:00:00:00:00:22', '--rule', 'one-client', '--table', 'toVM',
            '--target', '203.0.113.7', '--host', 'example.com', '--output', str(result),
        ], check=True)
        install = (result / 'install.rsc').read_text()
        rules = [line for line in install.splitlines() if line.startswith('/ip firewall mangle add ')]
        def rule(name):
            return next((line for line in rules if line.endswith(f'comment="dnscomplex-client-{name}"')), '')
        self.assertIn('connection-state=new', rule('https-backup-new'))
        self.assertIn('tcp-flags=syn,!ack', rule('https-backup-new'))
        self.assertIn('disabled=yes', rule('https-backup-new'))
        self.assertIn('connection-mark=no-mark', rule('https-primary-new'))
        self.assertIn('dst-address=203.0.113.7 protocol=tcp dst-port=443', rule('https-primary-new'))
        self.assertIn('new-routing-mark=toVM', rule('https-keep-primary'))
        self.assertIn('action=accept', rule('https-keep-backup'))
        self.assertLess(rules.index(rule('probe-route')), rules.index(rule('https-backup-new')))
        self.assertLess(rules.index(rule('https-backup-new')), rules.index(rule('https-primary-new')))
        source = next(line for line in install.splitlines() if line.startswith('/system script add name="dnscomplex-client-health"'))
        self.assertIn('>= 3', source)
        self.assertNotIn('set \$primary disabled=yes', source)
        self.assertIn('https-backup-new', source)
        self.assertEqual(source.count('/tool fetch'), 1)
        self.assertIn('as-value', source)
        self.assertIn('/client-health', source)
        self.assertRegex(source, r':set healthy .*clientResult.*status.*finished')
        self.assertNotIn('/healthz', source)
        self.assertIn('dnscomplex-client-probe-misses', source)

    def test_group_members_scope_their_own_rules_and_reports(self):
        for last, other in ((22, 53), (53, 22)):
            result = self.root / f'member-{last}'
            subprocess.run([
                'python3', str(self.helper), 'render', '--group-member',
                '--client', f'192.168.50.{last}', '--mac', f'02:00:00:00:00:{last}',
                '--rule', f'member-{last}', '--table', 'toVM', '--target', '203.0.113.7',
                '--host', 'example.com', '--report-port', str(19100 + last), '--output', str(result),
            ], check=True)
            install = (result / 'install.rsc').read_text()
            remove = (result / 'remove.rsc').read_text()
            own = f'dnscomplex-peer-192-168-50-{last}-'
            self.assertIn(f'name="{own}health"', install)
            self.assertIn(f'comment~"^{own}"', remove)
            self.assertIn(f'http://192.168.50.{last}:{19100 + last}/client-health', install)
            self.assertIn(f'src-address=192.168.50.{last}', install)
            self.assertNotIn(f'192.168.50.{other}', install + remove)
            self.assertNotIn('comment~"^dnscomplex-client-"', remove)

    def test_trial_artifacts_include_scoped_return_route_and_rollback(self):
        result = self.root / 'trial'
        subprocess.run([
            'python3', str(self.helper), 'render', '--group-member', '--trial-seconds', '90',
            '--client', '192.168.50.53', '--mac', '02:00:00:00:00:53',
            '--rule', 'member-53', '--table', 'toVM', '--target', '203.0.113.7',
            '--host', 'example.com', '--report-port', '19126', '--output', str(result),
        ], check=True)
        install = (result / 'install.rsc').read_text()
        self.assertIn(':delay 90s', install)
        self.assertIn('commit.rsc', (result / 'README.txt').read_text())
        self.assertIn('19126/client-health', install)
        route = result / 'return-route.sh'
        subprocess.run(['bash', '-n', str(route)], check=True)
        self.assertIn('192.168.50.53/32', route.read_text())
        self.assertIn('via 192.168.50.253', route.read_text())

    def test_probe_publishes_only_to_its_current_scheduler_generation(self):
        result = self.root / 'ownership'
        subprocess.run([
            'python3', str(self.helper), 'render', '--group-member',
            '--client', '192.168.50.53', '--mac', '02:00:00:00:00:53',
            '--rule', 'member-53', '--table', 'toVM', '--target', '203.0.113.7',
            '--host', 'example.com', '--report-port', '19126',
            '--trial-seconds', '30', '--output', str(result),
        ], check=True)
        first = (result / 'install.rsc').read_text()
        profile = re.search(r'^:local instance "([0-9a-f]{64})"$', first, re.M)[1]
        source = next(line.split(' source=', 1)[1] for line in first.splitlines()
                      if line.startswith('/system script add name="dnscomplex-peer-192-168-50-53-health" '))
        before, after = source[1:-1].split(' . $instance . ', 1)
        # RouterOS quotes dollar signs to defer variable expansion until job execution.
        body = (json.loads(before.replace('\\$', '$')) + profile + '.2' +
                json.loads(after.replace('\\$', '$')))
        guard = (':if ([:len [/system scheduler find where '
                 'name="dnscomplex-peer-192-168-50-53-health" '
                 'and comment=$instance]] = 1) do={')
        self.assertTrue(body.startswith(f':local instance "{profile}.2"\n'))
        self.assertIn(guard, body)
        self.assertLess(body.index(':set healthy ('), body.index(guard))
        self.assertLess(body.index(guard), body.index(':if ($healthy)'))
        self.assertIn('\n        }\n    }', body)

    def test_identical_nontrial_renders_have_distinct_installation_identity(self):
        for grouped in (False, True):
            with self.subTest(group_member=grouped):
                result = self.root / f'nontrial-{grouped}'
                argv = [
                    'python3', str(self.helper), 'render',
                    '--client', '192.168.50.53', '--mac', '02:00:00:00:00:53',
                    '--rule', 'member-53', '--table', 'toVM',
                    '--target', '203.0.113.7', '--host', 'example.com',
                    '--report-port', '19126', '--output', str(result),
                ]
                if grouped:
                    argv.append('--group-member')
                profiles = []
                for _ in range(2):
                    subprocess.run(argv, check=True)
                    install = (result / 'install.rsc').read_text()
                    remove = (result / 'remove.rsc').read_text()
                    profile = re.search(r'^:local instance "([0-9a-f]{64})"$', install, re.M)[1]
                    self.assertIn(':set serial ($serial + 1)', install)
                    self.assertIn('comment=$instance', install)
                    self.assertIn('REMOVE_COMMAND=/system script run ', install)
                    self.assertNotIn('dc-import-', remove)
                    self.assertIn(f'and comment="{profile}"', remove)
                    self.assertNotIn('dc-route-trial-', install)
                    profiles.append(profile)
                self.assertNotEqual(profiles[0], profiles[1],
                                    'old callback must not identify a replacement as its own')

    def test_stale_and_failed_samples_fail_closed(self):
        self.assertTrue(self.helper.is_file(), str(self.helper))
        spec=importlib.util.spec_from_file_location('routeros_client',self.helper)
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        health=mod.Health()
        health.record((True,True,True),now=100)
        self.assertFalse(health.ready(now=100))
        health.record((True,True,True),now=102)
        self.assertTrue(health.ready(now=108))
        self.assertFalse(health.ready(now=108.01))
        health.record((True,True,False),now=109)
        health.record((True,True,True),now=110)
        self.assertFalse(health.ready(now=110))
        health.record((True,True,True),now=112)
        self.assertTrue(health.ready(now=112))

if __name__ == '__main__':
    unittest.main()
