import importlib.util
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('gateway_registry', ROOT / 'tools/gateway_registry.py')
registry_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(registry_module)


class GatewayRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1_800_000_000.0
        self.registry = registry_module.GatewayRegistry(Path(self.temp.name) / 'private' / 'registry.sqlite3',
                                                        clock=lambda: self.now)

    def configured(self, site='site-a', gateway='gw-1', role='primary'):
        self.registry.configure_gateway(site, gateway, role=role)
        return self.registry.provision_agent(site, gateway)

    def test_site_gateway_credentials_are_independent_hashed_and_revocable(self):
        first = self.configured('site-a', 'gw-1')
        second = self.configured('site-b', 'gw-1')
        self.assertNotEqual(first['token'], second['token'])
        with sqlite3.connect(self.registry.path) as db:
            stored = db.execute('SELECT token_hash FROM agents ORDER BY site').fetchall()
        self.assertEqual(len(stored), 2)
        self.assertNotIn(first['token'], {row[0] for row in stored})
        self.assertEqual(self.registry.authenticate(first['token'])['site'], 'site-a')
        self.registry.revoke_agent(first['agent_id'])
        with self.assertRaises(registry_module.Unauthorized):
            self.registry.authenticate(first['token'])
        self.assertEqual(self.registry.authenticate(second['token'])['site'], 'site-b')
        self.assertEqual(stat.S_IMODE(self.registry.path.stat().st_mode), 0o600)

    def test_snapshot_is_identity_scoped_masked_and_inventory_marks_stale(self):
        credential = self.configured('site-a', 'gw-1')
        self.registry.configure_gateway('site-b', 'gw-2', role='standby')
        snapshot = self.registry.record_snapshot(credential['token'], {
            'site': 'site-a', 'gateway': 'gw-1', 'version': '2.4.1', 'role': 'primary',
            'health': 'healthy', 'sampled_at': self.now, 'evidence_at': self.now,
            'diff': {'server': {'before': 'a', 'after': 'b'}, 'vpn_password': {'before': 'old-secret', 'after': 'new-secret'}},
        })
        self.assertEqual(snapshot['diff']['vpn_password'], '[masked]')
        with self.assertRaises(registry_module.Unauthorized):
            self.registry.record_snapshot(credential['token'], {
                'site': 'site-b', 'gateway': 'gw-2', 'version': '2.4.1', 'role': 'standby',
                'health': 'healthy', 'sampled_at': self.now, 'evidence_at': self.now, 'diff': {},
            })
        self.now += 301
        entries = self.registry.inventory(site='site-a', max_age=300)
        self.assertEqual(len(entries), 1)
        self.assertFalse(entries[0]['fresh'])
        self.assertEqual(entries[0]['health'], 'healthy')
        self.assertEqual(len(self.registry.inventory(site='site-b')), 1)

    def test_inventory_handles_ten_preconfigured_gateways_and_filters_by_site(self):
        for index in range(10):
            site = f'site-{index // 2}'
            gateway = f'gw-{index}'
            credential = self.configured(site, gateway)
            self.registry.record_snapshot(credential['token'], {
                'site': site, 'gateway': gateway, 'version': '2.4.1', 'role': 'primary',
                'health': 'healthy', 'sampled_at': self.now, 'evidence_at': self.now, 'diff': {},
            })
        self.assertEqual(len(self.registry.inventory()), 10)
        self.assertEqual(len(self.registry.inventory(site='site-1')), 2)
        self.assertEqual(len(self.registry.inventory(gateway='gw-9')), 1)

    def test_diagnostic_report_without_release_evidence_can_update_inventory(self):
        credential = self.configured()
        entry = self.registry.record_snapshot(credential['token'], {**self.snapshot(), 'evidence_at': None})
        self.assertTrue(entry['fresh'])
        self.assertIsNone(entry['evidence_at'])

    def test_rollout_requires_registered_fresh_target_and_exact_agent_approval(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        with self.assertRaises(registry_module.Forbidden):
            self.registry.enqueue_rollout('op-1', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                          approved_agents={})
        with self.assertRaises(registry_module.Forbidden):
            self.registry.enqueue_rollout('op-1', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                          approved_agents={'site-a/gw-1': 'other-agent'})
        with self.assertRaises(registry_module.NotFound):
            self.registry.enqueue_rollout('op-2', 'candidate-1', [{'site': 'unknown', 'gateway': 'gw-x'}],
                                          approved_agents={})
        queue = self.registry.enqueue_rollout('op-3', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                              approved_agents={'site-a/gw-1': credential['agent_id']})
        self.assertEqual(queue['items'][0]['state'], 'pending')
        self.assertEqual(self.registry.enqueue_rollout('op-3', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                                       approved_agents={'site-a/gw-1': credential['agent_id']}), queue)
        with self.assertRaises(registry_module.Conflict):
            self.registry.enqueue_rollout('op-3', 'different-candidate', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                          approved_agents={'site-a/gw-1': credential['agent_id']})

    def test_adapter_is_injected_identity_checked_and_operation_ids_are_recorded(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        self.registry.enqueue_rollout('batch-1', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                      approved_agents={'site-a/gw-1': credential['agent_id']})
        calls = []

        def adapter(request):
            calls.append(request)
            return {'site': 'site-a', 'gateway': 'gw-1', 'agent_id': credential['agent_id'],
                    'state': 'verified', 'operation_id': 'apply-actual-123', 'evidence_at': self.now,
                    'verified': True, 'result': {'verified': True}}

        result = self.registry.run_next('batch-1', adapter=adapter)
        self.assertEqual(result['items'][0]['state'], 'verified')
        self.assertEqual(result['items'][0]['actual_operation_id'], 'apply-actual-123')
        self.assertEqual(calls[0]['site'], 'site-a')
        self.assertEqual(self.registry.run_next('batch-1', adapter=adapter), result)

    def test_identity_mismatch_blocks_queue_and_no_adapter_blocks_are_deterministic(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        self.registry.enqueue_rollout('batch-2', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                      approved_agents={'site-a/gw-1': credential['agent_id']})

        def mismatch(_request):
            return {'site': 'site-other', 'gateway': 'gw-1', 'agent_id': credential['agent_id'],
                    'state': 'verified', 'operation_id': 'apply-actual-456', 'evidence_at': self.now, 'verified': True}

        result = self.registry.run_next('batch-2', adapter=mismatch)
        self.assertEqual(result['items'][0]['state'], 'blocked')
        self.assertEqual(result['items'][0]['actual_operation_id'], 'apply-actual-456')
        with self.assertRaises(registry_module.ValidationError):
            self.registry.run_next('batch-2', adapter=None)

    def test_verified_requires_fresh_explicit_acceptance_evidence(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        self.registry.enqueue_rollout('batch-evidence', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                      approved_agents={'site-a/gw-1': credential['agent_id']})

        def no_evidence(_request):
            return {'site': 'site-a', 'gateway': 'gw-1', 'agent_id': credential['agent_id'],
                    'state': 'verified', 'operation_id': 'apply-actual-evidence'}

        result = self.registry.run_next('batch-evidence', adapter=no_evidence)
        self.assertEqual(result['items'][0]['state'], 'blocked')
        self.assertEqual(result['items'][0]['actual_operation_id'], 'apply-actual-evidence')

    def test_rollout_advances_one_target_and_stops_after_rollback(self):
        first = self.configured('site-a', 'gw-1', 'primary')
        second = self.configured('site-b', 'gw-2', 'standby')
        self.registry.record_snapshot(first['token'], self.snapshot())
        self.registry.record_snapshot(second['token'], {**self.snapshot(), 'site': 'site-b', 'gateway': 'gw-2', 'role': 'standby'})
        self.registry.enqueue_rollout('batch-stop', 'candidate-1', [
            {'site': 'site-b', 'gateway': 'gw-2'}, {'site': 'site-a', 'gateway': 'gw-1'}],
            approved_agents={'site-a/gw-1': first['agent_id'], 'site-b/gw-2': second['agent_id']})
        calls = []

        def rollback(request):
            calls.append(request)
            return {'site': request['site'], 'gateway': request['gateway'],
                    'agent_id': request['approved_agent_id'], 'state': 'rollback',
                    'operation_id': 'rollback-op-1'}

        result = self.registry.run_next('batch-stop', adapter=rollback)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result['items'][0]['state'], 'rollback')
        self.assertEqual(result['items'][0]['actual_operation_id'], 'rollback-op-1')
        self.assertEqual(result['items'][1]['state'], 'blocked')

    def test_verified_rollout_waits_for_next_explicit_queue_step(self):
        first = self.configured('site-a', 'gw-1', 'primary')
        second = self.configured('site-b', 'gw-2', 'primary')
        self.registry.record_snapshot(first['token'], self.snapshot())
        self.registry.record_snapshot(second['token'], {**self.snapshot(), 'site': 'site-b', 'gateway': 'gw-2'})
        self.registry.enqueue_rollout('batch-serial', 'candidate-1', [
            {'site': 'site-b', 'gateway': 'gw-2'}, {'site': 'site-a', 'gateway': 'gw-1'}],
            approved_agents={'site-a/gw-1': first['agent_id'], 'site-b/gw-2': second['agent_id']})
        calls = []

        def verifier(request):
            calls.append(request['site'])
            return {'site': request['site'], 'gateway': request['gateway'],
                    'agent_id': request['approved_agent_id'], 'state': 'verified',
                    'operation_id': f'actual-{request["site"]}', 'verified': True, 'evidence_at': self.now}

        one = self.registry.run_next('batch-serial', adapter=verifier)
        self.assertEqual(calls, ['site-a'])
        self.assertEqual([item['state'] for item in one['items']], ['verified', 'pending'])
        two = self.registry.run_next('batch-serial', adapter=verifier)
        self.assertEqual(calls, ['site-a', 'site-b'])
        self.assertEqual([item['state'] for item in two['items']], ['verified', 'verified'])
        self.assertEqual(two['state'], 'complete')

    def test_stale_or_unhealthy_evidence_blocks_without_invoking_adapter(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        self.registry.enqueue_rollout('batch-3', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                      approved_agents={'site-a/gw-1': credential['agent_id']})
        self.now += 301
        invoked = []
        result = self.registry.run_next('batch-3', adapter=lambda request: invoked.append(request))
        self.assertEqual(result['items'][0]['state'], 'blocked')
        self.assertEqual(invoked, [])

    def test_running_item_reopened_after_interruption_uses_reconcile_never_apply(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        self.registry.enqueue_rollout('resume', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                      approved_agents={'site-a/gw-1': credential['agent_id']})

        def interrupted(_request):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.registry.run_next('resume', adapter=interrupted)
        reopened = registry_module.GatewayRegistry(self.registry.path, clock=lambda: self.now)
        calls = []

        def reconcile(request):
            calls.append(request)
            return {'site': request['site'], 'gateway': request['gateway'],
                    'agent_id': request['approved_agent_id'], 'state': 'rollback',
                    'operation_id': 'real-existing-operation'}

        result = reopened.run_next('resume', adapter=lambda _: self.fail('re-applied an interrupted rollout'),
                                   reconcile=reconcile)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]['operation_id'], 'resume')
        self.assertEqual(result['items'][0]['state'], 'rollback')
        self.assertEqual(result['state'], 'halted')

    def test_concurrent_batches_cannot_modify_the_same_gateway(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        for batch in ('first', 'next'):
            self.registry.enqueue_rollout(batch, 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                          approved_agents={'site-a/gw-1': credential['agent_id']})

        def apply(request):
            waiting = self.registry.run_next('next', adapter=lambda _: self.fail('concurrent writer started'))
            self.assertEqual(waiting['items'][0]['state'], 'pending')
            return {'site': request['site'], 'gateway': request['gateway'],
                    'agent_id': request['approved_agent_id'], 'state': 'verified',
                    'operation_id': 'applied-first', 'verified': True, 'evidence_at': self.now}

        finished = self.registry.run_next('first', adapter=apply)
        self.assertEqual(finished['state'], 'complete')

    def test_live_adapter_cannot_be_reconciled_by_another_registry_instance(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        self.registry.enqueue_rollout('concurrent-reconcile', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                      approved_agents={'site-a/gw-1': credential['agent_id']})
        other = registry_module.GatewayRegistry(self.registry.path, clock=lambda: self.now)
        contender_states = []
        calls = []

        def rollback(request):
            calls.append('reconcile')
            return {'site': request['site'], 'gateway': request['gateway'],
                    'agent_id': request['approved_agent_id'], 'state': 'rollback',
                    'operation_id': 'existing-operation'}

        def apply(request):
            conflict = other.run_next('concurrent-reconcile', adapter=lambda _: calls.append('apply-again'),
                                      reconcile=rollback)
            contender_states.append(conflict['items'][0]['state'])
            return {'site': request['site'], 'gateway': request['gateway'],
                    'agent_id': request['approved_agent_id'], 'state': 'verified',
                    'operation_id': 'existing-operation', 'verified': True, 'evidence_at': self.now}

        result = self.registry.run_next('concurrent-reconcile', adapter=apply)
        self.assertEqual(calls, [])
        self.assertEqual(contender_states, ['running'])
        self.assertEqual(result['state'], 'complete')

    def test_adapter_keeps_execution_lock_if_controller_dies(self):
        credential = self.configured()
        self.registry.record_snapshot(credential['token'], self.snapshot())
        self.registry.enqueue_rollout('controller-loss', 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                      approved_agents={'site-a/gw-1': credential['agent_id']})
        release = Path(self.temp.name) / 'release-worker'
        self.addCleanup(release.touch, exist_ok=True)
        worker = '''from pathlib import Path
import sys,time
marker = Path(sys.argv[1])
until = time.monotonic()+6
while time.monotonic() < until and not marker.exists():
    time.sleep(.02)
'''
        controller = '''import os,signal,subprocess,sys
sys.path.insert(0, sys.argv[1])
from gateway_registry import GatewayRegistry
registry = GatewayRegistry(sys.argv[2], clock=lambda: float(sys.argv[3]))
def apply(request):
    subprocess.Popen([sys.executable, '-c', sys.argv[4], sys.argv[5]],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     pass_fds=(request['execution_lock_fd'],))
    os.kill(os.getpid(), signal.SIGKILL)
registry.run_next('controller-loss', apply)
'''
        result = subprocess.run([sys.executable, '-c', controller, str(ROOT / 'tools'), str(self.registry.path),
                                 str(self.now), worker, str(release)], timeout=5)
        self.assertEqual(result.returncode, -signal.SIGKILL)
        calls = []

        def reconcile(request):
            calls.append('reconcile')
            return {'site': request['site'], 'gateway': request['gateway'],
                    'agent_id': request['approved_agent_id'], 'state': 'rollback',
                    'operation_id': 'same-gateway-operation'}

        def run():
            return self.registry.run_next('controller-loss', adapter=lambda _: calls.append('apply-again'),
                                          reconcile=reconcile)

        self.assertEqual(run()['items'][0]['state'], 'running')
        self.assertEqual(calls, [])
        release.touch()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            result = run()
            if result['items'][0]['state'] == 'rollback':
                break
            time.sleep(.02)
        self.assertEqual(result['items'][0]['state'], 'rollback')
        self.assertEqual(calls, ['reconcile'])

    def test_evidence_predating_apply_or_revoked_identity_cannot_advance(self):
        for mutation in ('earlier', 'revoked'):
            with self.subTest(mutation=mutation):
                credential = self.configured()
                self.registry.record_snapshot(credential['token'], self.snapshot())
                self.registry.enqueue_rollout(mutation, 'candidate-1', [{'site': 'site-a', 'gateway': 'gw-1'}],
                                              approved_agents={'site-a/gw-1': credential['agent_id']})

                def apply(request):
                    if mutation == 'revoked':
                        self.registry.revoke_agent(credential['agent_id'])
                    return {'site': request['site'], 'gateway': request['gateway'],
                            'agent_id': request['approved_agent_id'], 'state': 'verified', 'operation_id': 'existing',
                            'verified': True, 'evidence_at': self.now - (1 if mutation == 'earlier' else 0)}

                self.assertEqual(self.registry.run_next(mutation, adapter=apply)['state'], 'halted')

    def snapshot(self):
        return {'site': 'site-a', 'gateway': 'gw-1', 'version': '2.4.1', 'role': 'primary',
                'health': 'healthy', 'sampled_at': self.now, 'evidence_at': self.now, 'diff': {}}


if __name__ == '__main__':
    unittest.main()
