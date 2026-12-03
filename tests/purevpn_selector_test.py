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
