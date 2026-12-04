from datetime import datetime, timezone
import importlib.util
import json
import os
import sys
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('policy_rollout', ROOT / 'tools/policy_rollout.py')
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)


class PolicyRolloutGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.operations = self.root / 'operations'
        self.operations.mkdir(mode=0o700)
        self.operation_id = 'a' * 32
        self.candidate = 'b' * 64
        self.scope = ['lan-client-a', 'lan-client-b']
        self.now = time.time()
        self.approval = {'approval_id': 'c' * 32, 'approved_by': 'operator-a',
                         'operation_id': self.operation_id, 'candidate_sha256': self.candidate,
                         'scope': self.scope, 'approved_at': self.now - 1,
                         'expires_at': self.now + 600,
                         'probe': {'resolver': '192.0.2.53', 'domain': 'probe.example',
                                   'https_url': 'https://probe.example/status',
                                   'ipv6_policy': 'required', 'egress_cidrs': ['203.0.113.0/24']}}
        self.window = policy.prepare_rollout(self.approval, total_budget=300, now=self.now)
        self.write_manifest()

    def write_manifest(self, **changes):
        directory = self.operations / self.operation_id
        directory.mkdir(mode=0o700, exist_ok=True)
        record = {'schema_version': 1, 'id': self.operation_id, 'action': 'set-ipsec',
                  'phase': 'committed',
                  'owner_unit': f'dnscomplex-operation@{self.operation_id}.service',
                  'deadline': int(self.now + 240), 'rollback_state': 'not-needed',
                  'error_code': '', 'candidate_sha256': self.candidate}
        record.update(changes)
        path = directory / 'manifest.json'
        path.write_text(json.dumps(record))
        path.chmod(0o600)
        return path

    def sample(self, identity, *, sampled_at=None, changes=None):
        stamp = datetime.fromtimestamp(sampled_at or time.time(), timezone.utc).isoformat().replace('+00:00', 'Z')
        result = {'schema_version': 1, 'source_identity': identity, 'sampled_at': stamp,
                  'timeout_seconds': 5.0, 'elapsed_seconds': 0.25, 'deadline_exceeded': False,
                  'dns': {'A': {'status': 'success', 'addresses': ['203.0.113.10']},
                          'AAAA': {'status': 'success', 'addresses': ['2001:db8::10']}},
                  'https': {'status': 'success', 'http_status': 200},
                  'egress': {'status': 'verified', 'ip': '203.0.113.10', 'evidence': 'https_response'}}
        result.update(changes or {})
        return result

    def capture(self, identity='lan-client-a', **sample_changes):
        with patch.object(policy.lan_probe, 'sample', return_value=self.sample(identity, **sample_changes)):
            return policy.capture_lan_probe(self.window, identity=identity, resolver='192.0.2.53',
                                            domain='probe.example', https_url='https://probe.example/status')

    def test_gate_requires_approved_scope_and_unexpired_total_deadline(self):
        with self.assertRaises(policy.GateError):
            policy.prepare_rollout({**self.approval, 'scope': []}, total_budget=300, now=self.now)
        with self.assertRaises(policy.GateError):
            policy.prepare_rollout({**self.approval, 'expires_at': self.now + 20}, total_budget=300, now=self.now)
        with self.assertRaises(policy.GateError):
            policy.prepare_rollout(self.approval, total_budget=3601, now=self.now)

    def test_only_completed_lan_sample_plus_real_operation_manifest_can_verify(self):
        samples = [self.capture(identity) for identity in self.scope]
        receipt = policy.verify_batch(self.window, self.operations, samples, batch_scope=self.scope, now=time.time())
        self.assertEqual(receipt.operation_id, self.operation_id)
        self.assertEqual(receipt.candidate_sha256, self.candidate)
        self.assertEqual(receipt.scope, tuple(self.scope))
        with self.assertRaises(policy.GateError):
            policy.verify_batch(self.window, self.operations, [self.sample('lan-client-a')],
                                batch_scope=self.scope, now=time.time())

    def test_wrong_candidate_operation_owner_or_nonterminal_manifest_blocks(self):
        probe = self.capture()
        for patch_value in ({'candidate_sha256': 'd' * 64}, {'id': 'e' * 32},
                            {'owner_unit': 'foreign.service'}, {'phase': 'rolled-back'},
                            {'phase': 'manual-intervention', 'rollback_state': 'failed'},
                            {'error_code': 'MONITORING_WARNING'}, {'action': 'arbitrary-script'}):
            with self.subTest(patch=patch_value):
                self.write_manifest(**patch_value)
                with self.assertRaises(policy.GateError):
                    policy.verify_batch(self.window, self.operations, [probe],
                                        batch_scope=['lan-client-a'], now=time.time())
        self.write_manifest()

    def test_failed_or_tampered_lan_sample_never_counts_as_pass(self):
        for changes in (
            {'deadline_exceeded': True},
            {'https': {'status': 'failure', 'http_status': 503}},
            {'egress': {'status': 'unknown', 'ip': None}},
            {'egress': {'status': 'verified', 'ip': '198.51.100.20', 'evidence': 'https_response'}},
            {'dns': {'A': {'status': 'failure', 'addresses': []}, 'AAAA': {'status': 'success', 'addresses': ['2001:db8::10']}}},
        ):
            with self.subTest(changes=changes):
                probe = self.capture(changes=changes)
                with self.assertRaises(policy.GateError):
                    policy.verify_batch(self.window, self.operations, [probe],
                                        batch_scope=['lan-client-a'], now=time.time())
        probe = self.capture()
        with self.assertRaises(policy.GateError):
            policy.verify_batch(self.window, self.operations, [probe],
                                batch_scope=['lan-client-b'], now=time.time())
        with self.assertRaises(policy.GateError):
            self.capture('unapproved-client')
        stale = self.capture(sampled_at=time.time() - 120)
        with self.assertRaises(policy.GateError):
            policy.verify_batch(self.window, self.operations, [stale],
                                batch_scope=['lan-client-a'], now=time.time())

    def test_ipv4_only_profile_requires_nodata_and_the_approved_egress(self):
        approval = {**self.approval, 'probe': {**self.approval['probe'], 'ipv6_policy': 'suppressed'}}
        self.window = policy.prepare_rollout(approval, total_budget=300, now=self.now)
        dns = {'A': {'status': 'success', 'addresses': ['203.0.113.10']},
               'AAAA': {'status': 'failure', 'reason': 'no_answer', 'addresses': []}}
        receipt = policy.verify_batch(self.window, self.operations, [self.capture(changes={'dns': dns})],
                                      batch_scope=['lan-client-a'], now=time.time())
        self.assertEqual(receipt.scope, ('lan-client-a',))
        with self.assertRaises(policy.GateError):
            policy.verify_batch(self.window, self.operations, [self.capture()],
                                batch_scope=['lan-client-a'], now=time.time())

    def test_probe_must_be_sampled_after_the_terminal_operation_manifest(self):
        probe = self.capture()
        manifest = self.write_manifest()
        modified_at = probe.completed_at + 1
        os.utime(manifest, (modified_at, modified_at))
        with self.assertRaises(policy.GateError):
            policy.verify_batch(self.window, self.operations, [probe],
                                batch_scope=['lan-client-a'], now=modified_at)

    def test_expansion_requires_sealed_recent_receipt_same_candidate_and_approved_scope(self):
        samples = [self.capture('lan-client-a')]
        receipt = policy.verify_batch(self.window, self.operations, samples,
                                      batch_scope=['lan-client-a'], now=time.time())
        grant = policy.authorize_next_batch(self.window, receipt, ['lan-client-b'],
                                            self.operations, now=time.time())
        self.assertEqual(grant.scope, ('lan-client-b',))
        with self.assertRaises(policy.GateError):
            policy.authorize_next_batch(self.window, {'verified': True}, ['lan-client-b'],
                                        self.operations, now=time.time())
        with self.assertRaises(policy.GateError):
            policy.authorize_next_batch(self.window, receipt, ['unapproved-client'],
                                        self.operations, now=time.time())
        with self.assertRaises(policy.GateError):
            policy.authorize_next_batch(self.window, receipt, ['lan-client-b'],
                                        self.operations, now=self.window.deadline + 1)
        self.write_manifest(error_code='MONITORING_WARNING')
        with self.assertRaises(policy.GateError):
            policy.authorize_next_batch(self.window, receipt, ['lan-client-b'],
                                        self.operations, now=time.time())

    def test_probe_capture_must_fit_remaining_total_deadline(self):
        short = policy.prepare_rollout(self.approval, total_budget=60, now=self.now)
        with patch.object(policy.time, 'time', return_value=short.deadline + 1):
            with self.assertRaises(policy.GateError):
                policy.capture_lan_probe(short, identity='lan-client-a', resolver='192.0.2.53',
                                         domain='probe.example', https_url='https://probe.example/status')

    def test_probe_parameters_are_pinned_to_approval(self):
        with self.assertRaises(policy.GateError):
            policy.capture_lan_probe(self.window, identity='lan-client-a', resolver='192.0.2.54',
                                     domain='probe.example', https_url='https://probe.example/status')

    def test_operation_manifest_symlink_or_permissive_file_is_rejected(self):
        probe = self.capture()
        manifest = self.operations / self.operation_id / 'manifest.json'
        manifest.chmod(0o644)
        with self.assertRaises(policy.GateError):
            policy.verify_batch(self.window, self.operations, [probe],
                                batch_scope=['lan-client-a'], now=time.time())
        manifest.unlink()
        target = self.root / 'target.json'
        target.write_text('{}')
        manifest.symlink_to(target)
        with self.assertRaises(policy.GateError):
            policy.verify_batch(self.window, self.operations, [probe],
                                batch_scope=['lan-client-a'], now=time.time())


    def test_signed_receipt_and_window_reload_in_a_new_process(self):
        store_dir = self.root / 'rollout-state'
        store = policy.RolloutStateStore(store_dir)
        store.save_window(self.window)
        receipt = policy.verify_batch(self.window, self.operations,
                                      [self.capture('lan-client-a')],
                                      batch_scope=['lan-client-a'], now=time.time())
        store.save_receipt(self.window, receipt, self.operations)
        script = r'''import importlib.util, json, sys, time
spec = importlib.util.spec_from_file_location('policy_rollout', sys.argv[1])
policy = importlib.util.module_from_spec(spec); spec.loader.exec_module(policy)
store = policy.RolloutStateStore(sys.argv[2])
window = store.load_window()
receipt = store.load_receipt(window, sys.argv[3])
print(json.dumps({'operation_id': window.operation_id, 'scope': receipt.scope,
                  'candidate_sha256': receipt.candidate_sha256}))
'''
        import subprocess
        output = subprocess.check_output([sys.executable, '-c', script, str(ROOT / 'tools/policy_rollout.py'),
                                          str(store_dir), str(self.operations)], text=True)
        record = json.loads(output)
        self.assertEqual(record['operation_id'], self.operation_id)
        self.assertEqual(record['scope'], ['lan-client-a'])
        self.assertEqual(record['candidate_sha256'], self.candidate)

    def test_state_store_keeps_only_hashes_not_probe_payloads(self):
        import sqlite3
        store_dir = self.root / 'rollout-state'
        store = policy.RolloutStateStore(store_dir)
        store.save_window(self.window)
        probe = self.capture('lan-client-a')
        receipt = policy.verify_batch(self.window, self.operations, [probe],
                                      batch_scope=['lan-client-a'], now=time.time())
        store.save_receipt(self.window, receipt, self.operations)
        with sqlite3.connect(store_dir / 'state.sqlite3') as db:
            contents = ' '.join(row[0] for row in db.execute('SELECT body FROM records'))
        self.assertNotIn(probe.payload_json, contents)
        self.assertNotIn('https_response', contents)
        self.assertIn(probe.payload_sha256, contents)

    def test_state_store_rejects_a_receipt_signed_by_another_local_store(self):
        import shutil
        source_dir = self.root / 'rollout-state-a'
        foreign_dir = self.root / 'rollout-state-b'
        source = policy.RolloutStateStore(source_dir)
        source.save_window(self.window)
        receipt = policy.verify_batch(self.window, self.operations,
                                      [self.capture('lan-client-a')],
                                      batch_scope=['lan-client-a'], now=time.time())
        source.save_receipt(self.window, receipt, self.operations)
        foreign = policy.RolloutStateStore(foreign_dir)
        shutil.copyfile(source_dir / 'state.sqlite3', foreign_dir / 'state.sqlite3')
        with self.assertRaises(policy.GateError):
            foreign.load_receipt(self.window, self.operations)

    def test_state_store_cannot_replace_window_to_reset_deadline_or_widen_scope(self):
        store = policy.RolloutStateStore(self.root / 'rollout-state')
        store.save_window(self.window)
        store.save_window(self.window)
        wider_approval = {**self.approval, 'scope': [*self.scope, 'lan-client-c']}
        wider = policy.prepare_rollout(wider_approval, total_budget=600, now=self.now)
        with self.assertRaises(policy.GateError):
            store.save_window(wider)
        saved = store.load_window()
        self.assertEqual(saved.deadline, self.window.deadline)
        self.assertEqual(saved.scope, self.window.scope)

    def test_state_store_rejects_substituted_receipt_evidence_and_scope(self):
        import sqlite3
        store_dir = self.root / 'rollout-state'
        store = policy.RolloutStateStore(store_dir)
        store.save_window(self.window)
        receipt = policy.verify_batch(self.window, self.operations,
                                      [self.capture('lan-client-a')],
                                      batch_scope=['lan-client-a'], now=time.time())
        store.save_receipt(self.window, receipt, self.operations)
        with sqlite3.connect(store_dir / 'state.sqlite3') as db:
            row = db.execute("SELECT body FROM records WHERE kind='receipt'").fetchone()
            body = json.loads(row[0])
            body['scope'] = ['lan-client-b']
            db.execute("UPDATE records SET body=? WHERE kind='receipt'", (json.dumps(body),))
        with self.assertRaises(policy.GateError):
            store.load_receipt(self.window, self.operations)

    def test_state_store_rejects_receipt_after_deadline_and_manifest_change(self):
        store = policy.RolloutStateStore(self.root / 'rollout-state')
        store.save_window(self.window)
        receipt = policy.verify_batch(self.window, self.operations,
                                      [self.capture('lan-client-a')],
                                      batch_scope=['lan-client-a'], now=time.time())
        store.save_receipt(self.window, receipt, self.operations)
        with self.assertRaises(policy.GateError):
            store.load_receipt(self.window, self.operations, now=self.window.deadline)
        self.write_manifest(candidate_sha256='d' * 64)
        with self.assertRaises(policy.GateError):
            store.load_receipt(self.window, self.operations)

    def test_state_store_retry_does_not_consume_failed_attempt_and_rejects_replay(self):
        store = policy.RolloutStateStore(self.root / 'rollout-state')
        store.save_window(self.window)
        receipt = policy.verify_batch(self.window, self.operations,
                                      [self.capture('lan-client-a')],
                                      batch_scope=['lan-client-a'], now=time.time())
        store.save_receipt(self.window, receipt, self.operations)
        with self.assertRaises(policy.GateError):
            store.authorize_next_batch(self.window, ['lan-client-a'], self.operations)
        grant = store.authorize_next_batch(self.window, ['lan-client-b'], self.operations)
        self.assertEqual(grant.scope, ('lan-client-b',))
        with self.assertRaises(policy.GateError):
            store.authorize_next_batch(self.window, ['lan-client-b'], self.operations)

    def _pilot_store_with_receipt(self, directory):
        store = policy.RolloutStateStore(directory)
        store.save_window(self.window)
        receipt = policy.verify_batch(self.window, self.operations, [self.capture('lan-client-a')],
                                      batch_scope=['lan-client-a'], now=time.time())
        store.save_receipt(self.window, receipt, self.operations)
        return store, receipt

    def test_rollout_preflight_does_not_consume_pilot_receipt_until_queue_binding(self):
        store, _receipt = self._pilot_store_with_receipt(self.root / 'pilot-state')
        args = {'rollout_operation_id': 'registry-rollout-1', 'candidate_sha256': self.candidate,
                'pilot_scope': ['lan-client-a'], 'rollout_scope': ['lan-client-b']}
        plan = store.preflight_rollout(self.window, self.operations, **args)
        self.assertEqual(plan['rollout_operation_id'], 'registry-rollout-1')
        # A hold/preflight alone leaves the one-use pilot receipt available.
        restored = store.load_receipt(self.window, self.operations)
        self.assertEqual(restored.scope, ('lan-client-a',))
        binding = store.bind_rollout(self.window, self.operations, **args)
        self.assertEqual(binding['rollout_scope'], ['lan-client-b'])
        self.assertEqual(store.bind_rollout(self.window, self.operations, **args), binding)
        with self.assertRaises(policy.GateError):
            store.preflight_rollout(self.window, self.operations,
                                    **{**args, 'rollout_operation_id': 'wrong-queue'})

    def test_bound_pilot_receipt_must_remain_fresh_before_next_queued_item(self):
        store, _receipt = self._pilot_store_with_receipt(self.root / 'pilot-state')
        args = {'rollout_operation_id': 'registry-rollout-1', 'candidate_sha256': self.candidate,
                'pilot_scope': ['lan-client-a'], 'rollout_scope': ['lan-client-b']}
        store.bind_rollout(self.window, self.operations, **args)
        with self.assertRaises(policy.GateError):
            store.preflight_rollout(self.window, self.operations, **args, now=self.now + 121)
        # An already running item may still reconcile against its original lease start.
        binding = store.preflight_rollout(self.window, self.operations, **args,
                                          now=self.now + 121, allow_expired=True,
                                          started_at=self.now + 1)
        self.assertEqual(binding['rollout_operation_id'], 'registry-rollout-1')

    def test_rollout_binding_rejects_wrong_candidate_scope_and_expired_window(self):
        store, _receipt = self._pilot_store_with_receipt(self.root / 'pilot-state')
        args = {'rollout_operation_id': 'registry-rollout-1', 'candidate_sha256': self.candidate,
                'pilot_scope': ['lan-client-a'], 'rollout_scope': ['lan-client-b']}
        store.bind_rollout(self.window, self.operations, **args)
        for changes in ({'candidate_sha256': 'd' * 64}, {'rollout_scope': ['lan-client-a']},
                        {'pilot_scope': ['lan-client-b']}):
            with self.subTest(changes=changes), self.assertRaises(policy.GateError):
                store.preflight_rollout(self.window, self.operations, **{**args, **changes})
        with self.assertRaises(policy.GateError):
            store.preflight_rollout(self.window, self.operations, **args, now=self.window.deadline)

    def test_rollout_binding_pins_each_target_scope_adapter_and_agent(self):
        store, _receipt = self._pilot_store_with_receipt(self.root / 'pilot-state')
        args = {'rollout_operation_id': 'registry-rollout-1', 'candidate_sha256': self.candidate,
                'pilot_scope': ['lan-client-a'], 'rollout_scope': ['lan-client-b'],
                'target_bindings': {'site-a/gw-a': {'scope': ['lan-client-b'],
                                    'adapter_sha256': 'e' * 64, 'agent_id': 'agent-a'}}}
        store.bind_rollout(self.window, self.operations, **args)
        changes = [
            {'target_bindings': {'site-a/gw-a': {'scope': ['lan-client-b'],
                                'adapter_sha256': 'f' * 64, 'agent_id': 'agent-a'}}},
            {'target_bindings': {'site-a/gw-a': {'scope': ['lan-client-b'],
                                'adapter_sha256': 'e' * 64, 'agent_id': 'agent-b'}}},
            {'target_bindings': {'site-a/gw-a': {'scope': ['lan-client-a'],
                                'adapter_sha256': 'e' * 64, 'agent_id': 'agent-a'}}},
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(policy.GateError):
                store.preflight_rollout(self.window, self.operations, **{**args, **change})

    def test_rollback_operation_manifest_requires_real_verified_rollback(self):
        operation_id = 'd' * 32
        directory = self.operations / operation_id
        directory.mkdir(mode=0o700)
        record = {'schema_version': 1, 'id': operation_id, 'action': 'set-ipsec',
                  'phase': 'rolled-back', 'owner_unit': f'dnscomplex-operation@{operation_id}.service',
                  'deadline': int(self.now + 240), 'rollback_state': 'verified', 'error_code': 'APPLY_FAILED',
                  'candidate_sha256': self.candidate}
        path = directory / 'manifest.json'
        path.write_text(json.dumps(record)); path.chmod(0o600)
        evidence = policy.verify_operation_manifest(self.operations, operation_id,
                                                    candidate_sha256=self.candidate,
                                                    terminal_state='rollback', started_at=self.now - 1,
                                                    now=time.time())
        self.assertEqual(evidence['phase'], 'rolled-back')
        path.write_text(json.dumps({**record, 'rollback_state': 'failed'})); path.chmod(0o600)
        with self.assertRaises(policy.GateError):
            policy.verify_operation_manifest(self.operations, operation_id,
                                             candidate_sha256=self.candidate,
                                             terminal_state='rollback', started_at=self.now - 1,
                                             now=time.time())

    def test_state_store_rejects_symlink_database(self):
        store_dir = self.root / 'rollout-state'
        store_dir.mkdir(mode=0o700)
        target = self.root / 'state-target.sqlite3'
        target.write_bytes(b'')
        (store_dir / 'state.sqlite3').symlink_to(target)
        with self.assertRaises(policy.GateError):
            policy.RolloutStateStore(store_dir)


if __name__ == '__main__':
    unittest.main()
