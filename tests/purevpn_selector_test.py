from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import purevpn_apply as apply
import purevpn_select as select
import purevpn_web as web


class Boundaries(unittest.TestCase):
    def test_shortlist_ranks_policy_then_fresh_service_rate_and_latency(self):
        now = 1000
        candidates = [
            {'profile': 'ai', 'region': 'US', 'hostname': 'slow.ptoserver.com'},
            {'profile': 'ai', 'region': 'HK', 'hostname': 'policy.ptoserver.com'},
            {'profile': 'ai', 'region': 'JP', 'hostname': 'stale.ptoserver.com'},
            {'profile': 'ai', 'region': 'JP', 'hostname': 'fast.ptoserver.com'},
        ]
        results = [
            {'hostname': 'slow.ptoserver.com', 'passed': True, 'country': 'US', 'successes': ['openai', 'openai'], 'attempts': [{}, {}, {}], 'latency_ms': 80, 'tested_at': now - 1},
            {'hostname': 'policy.ptoserver.com', 'passed': True, 'country': 'HK', 'successes': ['openai'], 'attempts': [{}], 'latency_ms': 1, 'tested_at': now - 1},
            {'hostname': 'stale.ptoserver.com', 'passed': True, 'country': 'JP', 'successes': ['openai', 'openai', 'openai'], 'attempts': [{}, {}, {}], 'latency_ms': 2, 'tested_at': now - select.FRESH - 1},
            {'hostname': 'fast.ptoserver.com', 'passed': True, 'country': 'JP', 'successes': ['openai', 'openai', 'openai'], 'attempts': [{}, {}, {}], 'latency_ms': 25, 'tested_at': now - 1},
        ]
        ranked = select.rank_results('ai', candidates, results, ['openai'], now)
        self.assertEqual([item['hostname'] for item in ranked], [
            'fast.ptoserver.com', 'slow.ptoserver.com', 'stale.ptoserver.com', 'policy.ptoserver.com'])
        self.assertFalse(ranked[2]['fresh'])

    def test_job_status_lookup_retains_snapshot_and_exposes_per_node_expiry(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            job_id = 'a' * 32
            value = {'id': job_id, 'action': 'test', 'profile': 'ai', 'runs': []}
            report = {'job_id': job_id, 'state': 'ready', 'tested_at': 100, 'results': [
                {'hostname': 'one.ptoserver.com', 'passed': True, 'tested_at': 100},
                {'hostname': 'two.ptoserver.com', 'passed': True, 'tested_at': 701}],
                'services': [], 'recommended': 'two.ptoserver.com', 'completed': 2, 'total': 2}
            with patch.object(select, 'ROOT', root), patch.object(select.time, 'time', return_value=1000):
                select.save_job(value)
                select.save_report('ai', report)
                found = select.status('ai', job_id=job_id)
            self.assertEqual(found['job_id'], job_id)
            self.assertEqual([r['fresh'] for r in found['results']], [False, True])
            self.assertEqual(found['recommended'], 'two.ptoserver.com')
            self.assertEqual(found['results'][1]['expires_at'], 1301)

    def test_job_snapshot_retention_keeps_recent_64_and_active_job(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            jobs = root / 'jobs'
            jobs.mkdir()
            ids = [f'{index:032x}' for index in range(70)]
            for index, job_id in enumerate(ids):
                directory = jobs / job_id
                directory.mkdir()
                select.save(directory / 'job.json', {'id': job_id, 'created_at': 1000 + index})
            active = ids[0]
            select.save(root / 'job.json', {'id': active})
            with patch.object(select, 'ROOT', root), patch.object(select, 'job_active', return_value=True):
                removed = select.prune_jobs(now=1000 + 69)
            retained = sorted(path.name for path in jobs.iterdir() if path.is_dir())
            self.assertEqual(len(retained), 64)
            self.assertIn(active, retained)
            self.assertIn(ids[-1], retained)
            self.assertEqual(len(removed), 6)

    def test_job_snapshot_retention_drops_expired_but_does_not_follow_symlink(self):
        with TemporaryDirectory() as temp, TemporaryDirectory() as outside:
            root, external = Path(temp), Path(outside)
            jobs = root / 'jobs'
            jobs.mkdir()
            expired = '1' * 32
            old = jobs / expired
            old.mkdir()
            select.save(old / 'job.json', {'id': expired, 'created_at': 100})
            marker = external / 'preserve'
            marker.write_text('untouched')
            (jobs / ('2' * 32)).symlink_to(external, target_is_directory=True)
            with patch.object(select, 'ROOT', root), patch.object(select, 'job_active', return_value=False):
                removed = select.prune_jobs(now=100 + 7 * 86400 + 1)
            self.assertEqual(removed, [expired])
            self.assertTrue(marker.exists())

    def test_job_snapshot_paths_reject_malformed_ids_without_accessing_outside(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            outside = root / 'escape'
            with patch.object(select, 'ROOT', root):
                for value in ('../escape', 'g' * 32, ''):
                    with self.subTest(value=value), self.assertRaises(select.Reject):
                        select.job_path(value, 'ai')
                    with self.subTest(save=value), self.assertRaises(select.Reject):
                        select.save_job({'id': value})
            self.assertFalse(outside.exists())

    def test_snapshot_pruning_does_not_change_live_private_status(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            live = {'state': 'testing', 'job_id': 'a' * 32, 'completed': 3, 'total': 8,
                    'results': [{'hostname': 'node.ptoserver.com', 'passed': True}]}
            select.save(root / 'ai.json', live)
            old_id = 'b' * 32
            old_dir = root / 'jobs' / old_id
            old_dir.mkdir(parents=True)
            select.save(old_dir / 'job.json', {'id': old_id, 'created_at': 100})
            with patch.object(select, 'ROOT', root), patch.object(select, 'job_active', return_value=False):
                select.prune_jobs(now=100 + 8 * 86400)
                self.assertEqual(select.status('ai', public=False), live)

    def test_job_status_route_accepts_job_id_and_rejects_invalid_id(self):
        class Headers(dict):
            def get_all(self, key):
                return None
        replies = []
        request = SimpleNamespace(path='/api/purevpn/status?profile=ai&job_id=' + 'a' * 32,
                                  command='GET', headers=Headers(),
                                  send_json=lambda body, code: replies.append((body, code)))
        with patch.object(web.subprocess, 'run', return_value=SimpleNamespace(stdout='{"ok":true,"value":{"state":"testing"}}')) as run:
            web.dispatch(request)
        self.assertEqual(replies[0][1], 200)
        self.assertEqual(run.call_args.args[0][-2:], ['ai', 'a' * 32])

    def test_selector_defaults_to_shortlist_and_displays_progress_and_expiry(self):
        source = (TOOLS / 'purevpn_selector.html').read_text()
        self.assertIn('顯示全部候選', source)
        self.assertIn('purevpnProgress', source)
        self.assertIn('有效至', source)
        self.assertIn('purevpn-filters-${profile}', source)
        self.assertIn('purevpn-services-${profile}', source)

    def test_parser_uses_the_vip_and_not_the_udp_port(self):
        response = '''cn-next: #107, ESTABLISHED, IKEv2, aa_i bb_r*
  local 'subscriber' @ 192.0.2.40[4500] [10.0.0.20]
  remote 'vendor' @ 198.51.100.11[4500]
  cn-next: #59, reqid 4, INSTALLED, TUNNEL-in-UDP, ESP:AES_CBC-128/HMAC_SHA2_256_128
'''
        with patch.object(apply, 'command', return_value=response):
            peer = apply.all_sas()['cn-next']
        self.assertEqual((peer['vip'], peer['id'], peer['peer']), ('10.0.0.20', 107, '198.51.100.11'))

    def test_cn_cannot_apply_hong_kong_even_if_another_check_passed(self):
        name = 'sx350601-ikev.ptoserver.com'
        config = {'CN_EGRESS_MODE': 'ipsec', 'CN_IPSEC_SERVER': name}
        with patch.object(select, 'catalog', return_value={'candidates': [{'profile': 'cn', 'hostname': name}]}), \
                patch.object(select, 'load_config', return_value=config), patch.object(select, 'status') as fetch:
            fetch.return_value = {'state': 'ready', 'tested_at': select.time.time(), 'proof': select.fingerprint('cn', config),
                                  'results': [{'hostname': name, 'passed': True, 'country': 'HK'}], 'services': []}
            with self.assertRaises(select.Reject):
                select.eligible({'profile': 'cn', 'hostname': name}, 'apply')
            fetch.return_value['results'][0]['country'] = 'CN'
            self.assertEqual(select.eligible({'profile': 'cn', 'hostname': name}, 'apply')['hostname'], name)

    def test_cross_origin_rejected_before_reading_body(self):
        class Headers(dict):
            def get_all(self, key):
                return [self[key]] if key in self else None

        replies = []
        request = SimpleNamespace(path='/api/purevpn/test', command='POST',
                                  headers=Headers(Host='192.0.2.40:8088', Origin='https://attacker.invalid'),
                                  send_json=lambda body, code: replies.append(code))
        web.dispatch(request)
        self.assertEqual(replies, [403])

    def test_all_node_scope_includes_both_profiles_without_truncation(self):
        nodes = [{'profile': 'ai', 'hostname': f'ai-{i}.ptoserver.com'} for i in range(26)]
        nodes += [{'profile': 'cn', 'hostname': f'cn-{i}.ptoserver.com'} for i in range(2)]
        with patch.object(select, 'catalog', return_value={'candidates': nodes}), patch.object(select, 'load_config', return_value={}):
            job = select.eligible({'profile': 'ai', 'scope': 'all', 'services': ['openai']}, 'test')
        self.assertEqual([(run['profile'], len(run['hostnames']), run['services']) for run in job['runs']],
                         [('ai', 26, ['openai']), ('cn', 2, [])])

    def test_only_a_logged_ike_rekey_can_continue_on_the_same_path(self):
        old = {'name': 'cn-next', 'id': 153, 'vip': '10.0.0.20', 'peer': '198.51.100.11', 'header': 'old'}
        new = {**old, 'id': 155, 'header': 'new'}
        log = '12[IKE] IKE_SA cn-next[155] rekeyed between 192.0.2.40[192.0.2.40]...198.51.100.11[pointtoserver.com]'
        for output, after, expected in ((log, new, True), ('', new, False),
                                        (log, {**new, 'vip': '10.35.4.96'}, False)):
            with patch.object(select.subprocess, 'run', return_value=SimpleNamespace(stdout=output, returncode=0)):
                self.assertEqual(select.continuous_ike({'cn': old}, {'cn': after}, 1796190484), expected)

    def test_management_template_embeds_login_only_on_https(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            (directory / 'purevpn_selector.html').write_text('<section><!-- PUREVPN_LOGIN --></section>')
            config = directory / 'login-url'
            config.write_text('https://192.0.2.40:8443/\n')
            with patch.object(web, 'DIRECTORY', directory), patch.object(web, 'LOGIN', config):
                https = web.render('<!-- PUREVPN_SELECTOR -->', '192.0.2.40:8443')
                http = web.render('<!-- PUREVPN_SELECTOR -->', '192.0.2.40:8088')
            self.assertIn('data-src="/purevpn/"', https)
            self.assertIn('href="https://192.0.2.40:8443/#split"', http)
            self.assertNotIn('<iframe', http)

    def test_rollback_reload_does_not_autostart_a_second_sa(self):
        source = '''connections {
  ai {
    version = 2
    remote_addrs = sx011801-ikev.ptoserver.com
    children {
      ai {
        start_action = start
        close_action = restart
        dpd_action = restart
      }
    }
  }
}
'''
        restored = apply.transform(source, 'ai', 'sx011801-ikev.ptoserver.com',
                                   'sx011801-ikev.ptoserver.com', quiet_start=True)
        self.assertIn('start_action = none', restored)
        self.assertIn('close_action = restart', restored)
        self.assertIn('dpd_action = restart', restored)
        self.assertIn('start_action = start', source)


if __name__ == '__main__':
    unittest.main()
