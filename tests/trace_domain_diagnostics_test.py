#!/usr/bin/env python3
"""Actual emitted CLI with private rule files and mock dig/nft/core commands."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT/'install.sh').read_text()
MANAGER = SOURCE.split("<<'MANAGER'\n", 1)[1].split('\nMANAGER\n', 1)[0]


class TraceDomainDiagnosticsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manager = self.root/'manager'; self.manager.write_text(MANAGER)
        self.bin = self.root/'bin'; self.bin.mkdir()
        self.geo = self.root/'var/lib/dnscomplex/geosite'; self.geo.mkdir(parents=True)
        self.config = self.root/'etc/sing-box/config.json'; self.config.parent.mkdir(parents=True)
        self.rules = {
            'ai': [{'domain_suffix': ['example.ai']}, {'domain': ['exact.ai']}],
            'cn': [{'domain_suffix': ['video.example']}],
        }
        self.fixture = {'A': ['198.51.100.10'], 'AAAA': [], 'ai4': [], 'cn4': [],
                        'ai_ready4': [{'prefix': {'addr': '0.0.0.0', 'len': 0}}],
                        'cn_ready4': []}
        stub = '''#!/usr/bin/env python3
import json,os,pathlib,sys,resource,time
name=pathlib.Path(sys.argv[0]).name
data=json.loads(pathlib.Path(os.environ['TRACE_FIXTURE']).read_text())
with open(os.environ['TRACE_CALLS'],'a') as out: out.write(name+' '+json.dumps(sys.argv[1:])+'\\n')
if name=='dig':
 if data.get('dns_delay'): time.sleep(data['dns_delay'])
 if data.get('dns_fail'): sys.exit(9)
 print('\\n'.join(data['AAAA' if 'AAAA' in sys.argv else 'A']))
elif name=='nft':
 if data.get('nft_delay'): time.sleep(data['nft_delay'])
 if data.get('report_limit'):
  pathlib.Path(os.environ['TRACE_CALLS']+'.limit').write_text(str(resource.getrlimit(resource.RLIMIT_FSIZE)[0]))
 if data.get('nft_fail'): sys.exit(1)
 s=sys.argv[-1]
 print(json.dumps({'nftables':[{'set':{'family':'inet','table':'dnscomplex','name':s,'type':'ipv6_addr' if s.endswith('6') else 'ipv4_addr','elem':data.get(s,[])}}]}))
elif name=='sing-box':
 if data.get('decompile_delay'): time.sleep(data['decompile_delay'])
 if data.get('decompile_fail'): sys.exit(1)
 target=sys.argv[sys.argv.index('--output')+1]
 pathlib.Path(target).write_text(pathlib.Path(sys.argv[-1]).read_text())
else: sys.exit(95)
'''
        for name in ('dig', 'nft', 'sing-box'):
            path = self.bin/name; path.write_text(stub); path.chmod(0o700)

    def trace(self, domain, policy_only=False):
        sets = []
        routes = []
        for profile in ('ai', 'cn'):
            tag = 'geosite-'+profile
            path = self.geo/(tag+'.srs')
            path.write_text(json.dumps({'version': 2, 'rules': self.rules[profile]}))
            sets.append({'type': 'local', 'tag': tag, 'format': 'binary',
                         'path': '/var/lib/dnscomplex/geosite/'+path.name})
            routes.append({'rule_set': tag, 'action': 'route', 'outbound': profile+'-ipsec'})
        self.config.write_text(json.dumps({'route': {'rule_set': sets, 'rules': routes, 'final': 'default'}}))
        if hasattr(self, 'rendered_config'):
            self.config.write_text(json.dumps(self.rendered_config))
            for entry in self.rendered_config['route']['rule_set']:
                profile = 'ai' if entry['tag'].startswith('geosite-ai-') else 'cn'
                path = self.root/entry['path'].lstrip('/')
                path.write_text(json.dumps({'version': 2, 'rules': self.rules[profile]}))
        if hasattr(self, 'route_override'):
            data = json.loads(self.config.read_text())
            data['route'].update(self.route_override)
            self.config.write_text(json.dumps(data))
        fixture = self.root/'fixture.json'; fixture.write_text(json.dumps(self.fixture))
        env = dict(os.environ, PATH=str(self.bin)+os.pathsep+os.environ['PATH'],
                   DNSCOMPLEX_FS_ROOT=str(self.root), TRACE_FIXTURE=str(fixture),
                   TRACE_CALLS=str(self.root/'calls'))
        body = 'source "$1"; shift; trace_domain_cmd "$@"'
        arguments = ['--policy-only', domain] if policy_only else [domain]
        return subprocess.run(['bash', '-c', body, '_', str(self.manager), *arguments],
                              env=env, capture_output=True, text=True, timeout=30)

    def test_policy_simulation_reads_routes_without_querying_dns_or_firewall(self):
        before = self.trace('api.example.ai', policy_only=True)
        self.rules['cn'].append({'domain_suffix': ['example.ai']})
        self.rules['ai'] = []
        after = self.trace('api.example.ai', policy_only=True)
        self.assertEqual((before.returncode, after.returncode), (0, 0))
        self.assertEqual(json.loads(before.stdout)['expected_outbound'], 'ai-ipsec')
        self.assertEqual(json.loads(after.stdout)['expected_outbound'], 'cn-ipsec')
        self.assertNotRegex((self.root/'calls').read_text(), r'(?m)^(nft|dig) ')

    def test_suffix_case_and_trailing_dot_match_domain_policy(self):
        result = self.trace('API.Example.AI.')
        self.assertEqual(result.returncode, 0, result.stderr+result.stdout)
        self.assertIn('profile=AI\n', result.stdout)
        self.assertIn('expected_outbound=ai-ipsec', result.stdout)
        self.assertIn('actual_outbound=unknown', result.stdout)

    def test_shared_ip_observation_never_reassigns_default_domain(self):
        self.fixture.update(ai4=['198.51.100.10'], cn4=['198.51.100.10'])
        result = self.trace('ordinary.example')
        self.assertIn('profile=default\n', result.stdout)
        self.assertIn('nftset[198.51.100.10]=AI,CN', result.stdout)
        self.assertIn('shared-ip', result.stdout)

    def test_exact_rule_does_not_match_child(self):
        self.assertIn('profile=AI\n', self.trace('exact.ai').stdout)
        self.assertIn('profile=default\n', self.trace('child.exact.ai').stdout)

    def test_overlap_keeps_configured_route_order_and_reports_both(self):
        self.rules['cn'].append({'domain_suffix': ['example.ai']})
        result = self.trace('api.example.ai')
        self.assertIn('profile=AI\n', result.stdout)
        self.assertIn('rule_overlap=AI,CN', result.stdout)

    def test_dns_failure_is_nonzero_with_action_and_no_connectivity_claim(self):
        self.fixture['dns_fail'] = True
        result = self.trace('example.ai')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('dns_status=unavailable', result.stdout)
        self.assertIn('recommended_action=', result.stdout)
        self.assertIn('actual_outbound=unknown', result.stdout)

    def test_closed_profile_gate_is_reported_without_repair(self):
        result = self.trace('video.example')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('profile_gate=closed', result.stdout)
        calls = (self.root/'calls').read_text()
        self.assertNotIn('restart', calls)
        self.assertNotIn('--load-all', calls)
        self.assertNotIn('"-f"', calls)

    def test_nft_error_is_unknown_not_closed_or_default(self):
        self.fixture['nft_fail'] = True
        result = self.trace('example.ai')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('profile_gate=unknown', result.stdout)
        self.assertIn('nftset[198.51.100.10]=unknown', result.stdout)

    def test_unknown_rule_semantics_do_not_guess_default(self):
        self.rules['ai'].insert(0, {'domain_regex': ['.*special.*']})
        result = self.trace('ordinary.example')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('profile=unknown\n', result.stdout)

    def test_unsupported_ip_or_domain_condition_is_not_treated_as_no_match(self):
        self.rules['ai'] = [{'domain': ['other.example'], 'ip_cidr': ['198.51.100.0/24']}]
        result = self.trace('ordinary.example')
        self.assertIn('profile=unknown\n', result.stdout)
        self.assertNotEqual(result.returncode, 0)

    def test_empty_regex_field_does_not_hide_default_or_later_cn_match(self):
        self.rules['ai'] = [{'domain_suffix': ['example.ai'], 'domain_regex': []}]
        self.assertIn('profile=default\n', self.trace('ordinary.example').stdout)
        self.assertIn('profile=CN\n', self.trace('video.example').stdout)

    def test_external_diagnostic_writers_have_hard_file_size_bound(self):
        self.fixture['report_limit'] = True
        self.trace('example.ai')
        limit = int((self.root/'calls.limit').read_text())
        self.assertGreater(limit, 0)
        self.assertLessEqual(limit, 8*1024*1024)

    def test_ipv6_evidence_is_reported_and_profile_ipv4_only_is_not_success(self):
        self.fixture.update(AAAA=['2001:db8::10'], ai6=['2001:db8::10'])
        result = self.trace('example.ai')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('nftset[2001:db8::10]=AI', result.stdout)
        self.assertIn('IPv4-only', result.stdout)
        self.assertIn('actual_outbound=unknown', result.stdout)

    def test_rule_set_read_failure_does_not_guess_default(self):
        self.fixture['decompile_fail'] = True
        result = self.trace('ordinary.example')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('profile=unknown\n', result.stdout)

    def test_keyword_matches_but_later_unknown_rule_does_not_mask_first_route(self):
        self.rules['ai'] = [{'domain_keyword': ['example']}]
        self.rules['cn'] = [{'domain_regex': ['.*']}]
        result = self.trace('ordinary.example')
        self.assertEqual(result.returncode, 0, result.stderr+result.stdout)
        self.assertIn('profile=AI\n', result.stdout)

    def test_slow_resolver_is_bounded_and_not_success(self):
        self.fixture['dns_delay'] = 4
        start = time.monotonic()
        result = self.trace('example.ai')
        self.assertLess(time.monotonic()-start, 6)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('dns_status=unavailable', result.stdout)

    def test_dns_evidence_is_truncated_with_explicit_failure(self):
        self.fixture['A'] = ['198.51.100.'+str(i) for i in range(1, 200)]
        result = self.trace('ordinary.example')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('evidence_truncated=true', result.stdout)
        self.assertLess(len(result.stdout), 16384)

    def test_untrusted_outbound_text_cannot_expand_or_inject_diagnostic_fields(self):
        self.route_override = {'rules': [], 'final': 'x'*20000+'\nactual_outbound=direct'}
        result = self.trace('ordinary.example')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('expected_outbound=unknown', result.stdout)
        self.assertNotIn('actual_outbound=direct', result.stdout)
        self.assertLess(len(result.stdout), 16384)

    def test_rule_order_follows_config_instead_of_profile_name(self):
        self.rules['cn'].append({'domain_suffix': ['example.ai']})
        self.fixture['cn_ready4'] = [{'prefix': {'addr': '0.0.0.0', 'len': 0}}]
        self.route_override = {'rules': [
            {'rule_set': 'geosite-cn', 'action': 'route', 'outbound': 'cn-xray'},
            {'rule_set': 'geosite-ai', 'action': 'route', 'outbound': 'ai-ipsec'},
        ]}
        result = self.trace('example.ai')
        self.assertEqual(result.returncode, 0, result.stderr+result.stdout)
        self.assertIn('profile=CN\n', result.stdout)
        self.assertIn('expected_outbound=cn-xray', result.stdout)
        self.assertIn('rule_overlap=CN,AI', result.stdout)

    def test_rendered_xray_policy_flows_into_trace_with_conditional_reject_visible(self):
        installer = self.root/'install.sh'; installer.write_text(SOURCE)
        render_root = self.root/'rendered'
        config = self.root/'render.env'
        config.write_text('''DNSCOMPLEX_NONINTERACTIVE=1
DEPLOY_MODE=routeros-policy
WAN_IFACE=eth0
ROUTEROS_LAN_IPV4=192.168.50.253
LINUX_LAN_IPV4=192.168.50.200
LAN_CLIENT_IPV4_CIDR=192.168.50.0/24
AI_IPSEC_USERNAME=fixture-ai
AI_IPSEC_PASSWORD=fixture-ai-pass
CN_IPSEC_USERNAME=fixture-cn
CN_IPSEC_PASSWORD=fixture-cn-pass
AI_EGRESS_MODE=xray
CN_EGRESS_MODE=xray
AI_QUIC_POLICY=reject
''')
        rendered = subprocess.run(['bash', str(installer), '--dry-run', '--config', str(config)],
                                  env={**os.environ, 'DNSCOMPLEX_ROOT': str(render_root)},
                                  capture_output=True, text=True, timeout=30)
        self.assertEqual(rendered.returncode, 0, rendered.stderr+rendered.stdout)
        self.rendered_config = json.loads((render_root/'etc/sing-box/config.json').read_text())
        result = self.trace('api.example.ai')
        self.assertEqual(result.returncode, 0, result.stderr+result.stdout)
        self.assertIn('profile=AI\n', result.stdout)
        self.assertIn('expected_outbound=ai-xray', result.stdout)
        self.assertIn('conditional transport reject', result.stdout)
        self.assertIn('actual_outbound=unknown', result.stdout)

    def test_all_diagnostic_stages_share_one_deadline(self):
        entries = [{'type': 'local', 'tag': 'set-'+str(i), 'format': 'binary',
                    'path': '/var/lib/dnscomplex/geosite/geosite-ai.srs'} for i in range(5)]
        self.route_override = {'rule_set': entries, 'rules': [
            {'rule_set': entry['tag'], 'action': 'route', 'outbound': 'ai-ipsec'}
            for entry in entries]}
        self.fixture.update(decompile_delay=1.5, dns_delay=1.5, nft_delay=0.7,
                            AAAA=['2001:db8::10'])
        start = time.monotonic()
        result = self.trace('ordinary.example')
        self.assertLess(time.monotonic()-start, 14)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('diagnostic_status=deadline-exceeded', result.stdout)
        self.assertIn('actual_outbound=unknown', result.stdout)

    def test_invalid_names_rejected_before_external_commands(self):
        for name in ('-bad', 'bad/name', 'a\nb', 'a..b', 'bad.example..', '192.0.2.1', 'a'*254):
            with self.subTest(name=name):
                result = self.trace(name)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root/'calls').exists())


if __name__ == '__main__':
    unittest.main()
