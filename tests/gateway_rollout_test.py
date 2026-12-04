from datetime import datetime, timezone
import contextlib
import hashlib
import io
import importlib.util
import json
import os
import signal
import subprocess
import sys
import sqlite3
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_SPEC = importlib.util.spec_from_file_location('gateway_registry', ROOT / 'tools/gateway_registry.py')
registry_module = importlib.util.module_from_spec(REGISTRY_SPEC)
REGISTRY_SPEC.loader.exec_module(registry_module)
POLICY_SPEC = importlib.util.spec_from_file_location('policy_rollout', ROOT / 'tools/policy_rollout.py')
policy_module = importlib.util.module_from_spec(POLICY_SPEC)
POLICY_SPEC.loader.exec_module(policy_module)
ROLLOUT_SPEC = importlib.util.spec_from_file_location('gateway_rollout', ROOT / 'tools/gateway_rollout.py')
rollout_module = importlib.util.module_from_spec(ROLLOUT_SPEC)
ROLLOUT_SPEC.loader.exec_module(rollout_module)


class GatewayRolloutCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        os.chmod(self.state, 0o700)
        self.registry_path = self.state / 'registry.sqlite3'
        self.registry = registry_module.GatewayRegistry(self.registry_path)
        self.operation_id = 'rollout-1'
        self.candidate = 'a' * 64
        self.site, self.gateway, self.agent_id = 'site-a', 'gw-1', 'agent-1'
        self._enqueue()
        self.operations_root = self.state / 'operations'
        self.operations_root.mkdir(mode=0o700)
        self.pilot_state = self.state / 'pilot-state'
        self.evidence_root = self.state / 'evidence'
        self.evidence_root.mkdir(mode=0o700)
        self.invocations = self.root / 'invocations.jsonl'
        self.child_pid = self.root / 'adapter-child.pid'

    def _enqueue(self):
        self.registry.configure_gateway(self.site, self.gateway, role='primary')
        credential = self.registry.provision_agent(self.site, self.gateway)
        self.agent_id = credential['agent_id']
        now = time.time()
        self.registry.record_snapshot(credential['token'], {
            'site': self.site, 'gateway': self.gateway, 'version': '1', 'role': 'primary',
            'health': 'healthy', 'sampled_at': now, 'evidence_at': now, 'diff': {},
        })
        self.registry.enqueue_rollout(self.operation_id, self.candidate,
                                      [{'site': self.site, 'gateway': self.gateway}],
                                      approved_agents={f'{self.site}/{self.gateway}': self.agent_id})

    def _write_manifest(self, operation_id, *, phase='committed', rollback_state='not-needed', error_code=''):
        directory = self.operations_root / operation_id
        directory.mkdir(mode=0o700, exist_ok=True)
        now = time.time()
        record = {'schema_version': 1, 'id': operation_id, 'action': 'set-ipsec',
                  'phase': phase, 'owner_unit': f'dnscomplex-operation@{operation_id}.service',
                  'deadline': int(now + 240), 'rollback_state': rollback_state,
                  'error_code': error_code, 'candidate_sha256': self.candidate}
        path = directory / 'manifest.json'
        path.write_text(json.dumps(record)); path.chmod(0o600)
        return path

    def _save_policy_receipt(self, state_dir, operation_id, scope, *, approved_scope=None, started_at=None, rollout_deadline=None, budget_limit=300):
        now = time.time()
        self._write_manifest(operation_id)
        budget = budget_limit if rollout_deadline is None else min(budget_limit, int(rollout_deadline - now))
        if budget < 60:
            raise AssertionError('fixture window needs at least 60 seconds remaining')
        approval = {'approval_id': 'c' * 32, 'approved_by': 'operator-a',
                    'operation_id': operation_id, 'candidate_sha256': self.candidate,
                    'scope': approved_scope or scope, 'approved_at': now - 1, 'expires_at': now + budget + 1,
                    'probe': {'resolver': '192.0.2.53', 'domain': 'probe.example',
                              'https_url': 'https://probe.example/status', 'ipv6_policy': 'required',
                              'egress_cidrs': ['203.0.113.0/24']}}
        window = policy_module.prepare_rollout(approval, total_budget=budget, now=now)
        store = policy_module.RolloutStateStore(state_dir)
        store.save_window(window)
        def sample(identity, **_kwargs):
            return {'schema_version': 1, 'source_identity': identity,
                    'sampled_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                    'timeout_seconds': 5.0, 'elapsed_seconds': 0.1, 'deadline_exceeded': False,
                    'dns': {'A': {'status': 'success', 'addresses': ['203.0.113.10']},
                            'AAAA': {'status': 'success', 'addresses': ['2001:db8::10']}},
                    'https': {'status': 'success', 'http_status': 200},
                    'egress': {'status': 'verified', 'ip': '203.0.113.10', 'evidence': 'https_response'}}
        with patch.object(policy_module.lan_probe, 'sample', side_effect=sample):
            probes = [policy_module.capture_lan_probe(window, identity=identity,
                      resolver=window.resolver, domain=window.domain, https_url=window.https_url)
                      for identity in scope]
        receipt = policy_module.verify_batch(window, self.operations_root, probes,
                                              batch_scope=scope, now=time.time())
        store.save_receipt(window, receipt, self.operations_root)
        return store

    def _fixture(self, *, terminal_state='verified', behavior='normal', rollback='not_needed', prepare_evidence=False):
        pilot_scope = ['lan-pilot']
        target_scope = ['lan-target']
        self._save_policy_receipt(self.pilot_state, 'c' * 32, ['lan-pilot'],
                                  approved_scope=['lan-pilot', 'lan-target'], budget_limit=300)
        executable = self.root / 'adapter-fixture.py'
        source = f'''#!{os.sys.executable}
import json, os, subprocess, sys, time
mode = sys.argv[1]
request = json.load(sys.stdin)
with open({str(self.invocations)!r}, 'a', encoding='utf-8') as stream:
    stream.write(json.dumps({{'mode': mode, 'request': request, 'worker_pid': os.getpid()}}) + "\\n")
if {behavior!r} == 'timeout' and mode == 'apply':
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
    open({str(self.child_pid)!r}, 'w').write(str(child.pid))
    time.sleep(30)
if {behavior!r} == 'oversize' and mode == 'apply':
    sys.stdout.write('x' * 100000)
    raise SystemExit(0)
response = {{
    'schema_version': 1,
    'candidate_sha256': request['candidate_sha256'],
    'scope': request['scope'],
    'actual_operation_id': 'd' * 32,
    'terminal_state': {terminal_state!r},
    'evidence_at': time.time(),
    'verified': {terminal_state == 'verified'!r},
    'readiness': {'ready' if terminal_state == 'verified' else 'not_ready'!r},
    'rollback': {rollback!r},
    'result': {{'fixture_mode': mode}}
}}
if {behavior!r} == 'wrong_candidate':
    response['candidate_sha256'] = 'f' * 64
if {behavior!r} == 'wrong_scope':
    response['scope'] = {{'site': 'foreign', 'gateway': request['scope']['gateway'], 'agent_id': request['scope']['agent_id']}}
print(json.dumps(response))
'''
        executable.write_text(source)
        executable.chmod(0o700)
        digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        allowlist_path = self.state / 'allowlist.json'
        allowlist = {
            'schema_version': 1,
            'operation_id': self.operation_id,
            'candidate_sha256': self.candidate,
            'pilot_scope': pilot_scope,
            'targets': {f'{self.site}/{self.gateway}': {
                'executable': str(executable), 'sha256': digest, 'scope': target_scope,
            }},
        }
        allowlist_path.write_text(json.dumps(allowlist))
        allowlist_path.chmod(0o600)
        return allowlist_path, executable

    def _run(self, allowlist, *, timeout=rollout_module.MAX_TIMEOUT):
        return rollout_module.run_rollout(self.registry_path, allowlist, self.operation_id,
                                          pilot_state=self.pilot_state, operations_root=self.operations_root,
                                          evidence_root=self.evidence_root, timeout=timeout)

    def _running_started_at(self):
        with sqlite3.connect(self.registry_path) as db:
            row = db.execute("SELECT updated_at FROM rollout_items WHERE operation_id=? AND state='running'",
                             (self.operation_id,)).fetchone()
        self.assertIsNotNone(row)
        return row[0]

    def _attach_target_receipt(self):
        started_at = self._running_started_at()
        pilot_window = policy_module.RolloutStateStore(self.pilot_state).load_window()
        self._save_policy_receipt(self.evidence_root / ('d' * 32), 'd' * 32, ['lan-target'],
                                  started_at=started_at, rollout_deadline=pilot_window.deadline)

    def _apply_then_attach_and_reconcile(self, allowlist, *, timeout=rollout_module.MAX_TIMEOUT):
        first = self._run(allowlist, timeout=timeout)
        self.assertEqual(first['items'][0]['state'], 'running')
        self._attach_target_receipt()
        return self._run(allowlist, timeout=timeout)

    def test_real_subprocess_apply_uses_fixed_protocol_and_persists_verified_result(self):
        allowlist, _executable = self._fixture()
        result = self._apply_then_attach_and_reconcile(allowlist)
        item = result['items'][0]
        self.assertEqual(result['state'], 'complete')
        self.assertEqual(item['state'], 'verified')
        self.assertEqual(item['actual_operation_id'], 'd' * 32)
        calls = [json.loads(line) for line in self.invocations.read_text().splitlines()]
        self.assertEqual([call['mode'] for call in calls], ['apply', 'reconcile'])
        request = calls[0]['request']
        self.assertEqual(request['protocol'], 'dnscomplex.gateway-rollout.v1')
        self.assertEqual(request['candidate_sha256'], self.candidate)
        self.assertEqual(request['scope'], {'site': self.site, 'gateway': self.gateway, 'agent_id': self.agent_id})
        self.assertNotIn('token', json.dumps(request).lower())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = rollout_module.main(['--registry', str(self.registry_path), '--allowlist', str(allowlist),
                                         '--pilot-state', str(self.pilot_state),
                                         '--operations-root', str(self.operations_root),
                                         '--evidence-root', str(self.evidence_root), self.operation_id])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())['state'], 'complete')

    def test_ambiguous_apply_then_verified_rollback_manifest_halts_rollout(self):
        allowlist, _executable = self._fixture(terminal_state='rollback', rollback='verified')
        first = self._run(allowlist)
        self.assertEqual(first['items'][0]['state'], 'running')
        self._write_manifest('d' * 32, phase='rolled-back', rollback_state='verified', error_code='APPLY_FAILED')
        result = self._run(allowlist)
        item = result['items'][0]
        self.assertEqual(result['state'], 'halted')
        self.assertEqual(item['state'], 'rollback')
        self.assertEqual(item['actual_operation_id'], 'd' * 32)
        calls = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
        self.assertEqual(calls, ['apply', 'reconcile'])

    def _assert_contract_violation_blocks(self, behavior):
        allowlist, _ = self._fixture(behavior=behavior)
        result = self._run(allowlist)
        self.assertEqual(result['state'], 'halted')
        self.assertEqual(result['items'][0]['state'], 'blocked')
        self.assertEqual(result['items'][0]['actual_operation_id'], 'd' * 32)

    def test_next_site_requires_reloaded_current_exact_previous_target_receipt(self):
        started_at = time.time() - 1
        rollout_deadline = time.time() + 240
        self._save_policy_receipt(self.evidence_root / ('d' * 32), 'd' * 32, ['lan-target'],
                                  started_at=started_at, rollout_deadline=rollout_deadline)
        scope = ['lan-target']
        proof = rollout_module._target_evidence('d' * 32, scope, self.candidate, started_at,
                                                rollout_deadline, self.operations_root, self.evidence_root)
        rollout = {'items': [{'state': 'verified', 'actual_operation_id': 'd' * 32,
                              'site': self.site, 'gateway': self.gateway,
                              'result': {'policy_evidence': proof}}]}
        entries = {f'{self.site}/{self.gateway}': {'scope': scope}}
        rollout_module._verify_prior_targets(rollout, entries, self.candidate, rollout_deadline,
                                             self.operations_root, self.evidence_root, 1)
        manifest = self.operations_root / ('d' * 32) / 'manifest.json'
        value = json.loads(manifest.read_text())
        manifest.write_text(json.dumps({**value, 'candidate_sha256': 'b' * 64})); manifest.chmod(0o600)
        with self.assertRaises(rollout_module.RolloutCliError):
            rollout_module._verify_prior_targets(rollout, entries, self.candidate, rollout_deadline,
                                                 self.operations_root, self.evidence_root, 1)

    def test_apply_subprocess_timeout_uses_original_window_remaining(self):
        allowlist, _ = self._fixture(behavior='timeout')
        self.pilot_state = self.state / 'short-pilot-state'
        self._save_policy_receipt(self.pilot_state, 'c' * 32, ['lan-pilot'],
                                  approved_scope=['lan-pilot', 'lan-target'], budget_limit=60)
        window = policy_module.RolloutStateStore(self.pilot_state).load_window()
        with patch.object(rollout_module.time, 'time', return_value=window.deadline - 0.5):
            started = time.monotonic()
            result = self._run(allowlist, timeout=30)
            duration = time.monotonic() - started
        self.assertEqual(result['items'][0]['state'], 'running')
        self.assertLess(duration, 3)
        request = json.loads(self.invocations.read_text().splitlines()[0])['request']
        self.assertEqual(request['deadline'], window.deadline)

    def test_expired_reconcile_cannot_promote_even_when_adapter_claims_verified(self):
        allowlist, _ = self._fixture()
        first = self._run(allowlist)
        self.assertEqual(first['items'][0]['state'], 'running')
        window = policy_module.RolloutStateStore(self.pilot_state).load_window()
        with patch.object(rollout_module.time, 'time', return_value=window.deadline + 1):
            result = self._run(allowlist)
        self.assertEqual(result['state'], 'halted')
        self.assertEqual(result['items'][0]['state'], 'blocked')
        self.assertEqual(result['items'][0]['actual_operation_id'], 'd' * 32)
        modes = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
        self.assertEqual(modes, ['apply', 'reconcile'])

    def test_missing_pilot_receipt_rejects_queue_before_claim_or_subprocess(self):
        allowlist, _ = self._fixture()
        # Replace only the in-memory path after setup with a nonexistent trusted state location.
        self.pilot_state = self.state / 'missing-pilot'
        with self.assertRaises(rollout_module.RolloutCliError):
            self._run(allowlist)
        self.assertEqual(self.registry.get_rollout(self.operation_id)['items'][0]['state'], 'pending')
        self.assertFalse(self.invocations.exists())

    def test_adapter_verified_claim_without_signed_operation_and_lan_receipt_stays_running(self):
        allowlist, _ = self._fixture(prepare_evidence=False)
        result = self._run(allowlist)
        self.assertEqual(result['items'][0]['state'], 'running')
        self.assertEqual(result['items'][0]['actual_operation_id'], None)
        calls = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
        self.assertEqual(calls, ['apply'])

    def test_candidate_substitution_durably_blocks_rollout(self):
        self._assert_contract_violation_blocks('wrong_candidate')

    def test_scope_substitution_durably_blocks_rollout(self):
        self._assert_contract_violation_blocks('wrong_scope')

    def test_callback_reloads_actual_queue_ordinal_before_applying_next_site(self):
        _original_allowlist, executable = self._fixture()
        pilot_state = self.state / 'pilot-state-race'
        self._save_policy_receipt(pilot_state, 'c' * 32, ['lan-pilot'],
                                  approved_scope=['lan-pilot', 'lan-target', 'lan-target-2'], budget_limit=300)
        allowlist = self.state / 'allowlist-race.json'
        entries = {
            f'{self.site}/{self.gateway}': {'executable': str(executable),
                'sha256': hashlib.sha256(executable.read_bytes()).hexdigest(), 'scope': ['lan-target']},
            'site-b/gw-b': {'executable': str(executable),
                'sha256': hashlib.sha256(executable.read_bytes()).hexdigest(), 'scope': ['lan-target-2']},
        }
        allowlist.write_text(json.dumps({'schema_version': 1, 'operation_id': self.operation_id,
            'candidate_sha256': self.candidate, 'pilot_scope': ['lan-pilot'], 'targets': entries}))
        allowlist.chmod(0o600)
        stale = {'operation_id': self.operation_id, 'candidate_id': self.candidate, 'state': 'queued',
            'items': [
                {'site': self.site, 'gateway': self.gateway, 'state': 'pending', 'agent_id': self.agent_id},
                {'site': 'site-b', 'gateway': 'gw-b', 'state': 'pending', 'agent_id': 'agent-b'},
            ]}
        live = {'operation_id': self.operation_id, 'candidate_id': self.candidate, 'state': 'running',
            'items': [
                {'site': self.site, 'gateway': self.gateway, 'state': 'verified', 'agent_id': self.agent_id,
                 'actual_operation_id': 'd' * 32, 'result': {}},
                {'site': 'site-b', 'gateway': 'gw-b', 'state': 'running', 'agent_id': 'agent-b'},
            ]}
        candidate = self.candidate

        class FakeRegistry:
            def __init__(self, _path):
                self.reads = 0

            def get_rollout(self, _operation_id):
                self.reads += 1
                return stale if self.reads == 1 else live

            def run_next(self, operation_id, adapter, *, reconcile):
                request = {'operation_id': operation_id, 'candidate_id': candidate,
                    'site': 'site-b', 'gateway': 'gw-b', 'approved_agent_id': 'agent-b',
                    'started_at': time.time(), 'execution_lock_fd': None}
                return {'response': adapter(request)}

        with patch.object(rollout_module.registry_module, 'GatewayRegistry', FakeRegistry):
            result = rollout_module.run_rollout(self.registry_path, allowlist, self.operation_id,
                pilot_state=pilot_state, operations_root=self.operations_root,
                evidence_root=self.evidence_root)
        self.assertEqual(result['response']['state'], 'blocked')
        self.assertEqual(result['response']['result']['policy_bridge'], 'pilot_window_or_prior_evidence_invalid')
        self.assertFalse(self.invocations.exists(), 'stale ordinal must not launch the next adapter')

    def test_allowlist_candidate_mismatch_fails_before_claiming_item(self):
        allowlist, _ = self._fixture()
        value = json.loads(allowlist.read_text())
        value['candidate_sha256'] = 'b' * 64
        allowlist.write_text(json.dumps(value))
        with self.assertRaises(rollout_module.RolloutCliError):
            self._run(allowlist)
        self.assertEqual(self.registry.get_rollout(self.operation_id)['items'][0]['state'], 'pending')
        self.assertFalse(self.invocations.exists())

    def test_timeout_or_output_overflow_leaves_running_for_reconcile(self):
        allowlist, _ = self._fixture(behavior='oversize')
        result = self._run(allowlist, timeout=1)
        self.assertEqual(result['items'][0]['state'], 'running')
        calls = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
        self.assertEqual(calls, ['apply'])
        # Only the independently signed operation/LAN receipt lets reconcile advance.
        self._attach_target_receipt()
        result = self._run(allowlist, timeout=1)
        self.assertEqual(result['items'][0]['state'], 'verified')
        calls = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
        self.assertEqual(calls, ['apply', 'reconcile'])

    def test_timeout_kills_owned_process_group_and_keeps_item_running(self):
        allowlist, _ = self._fixture(behavior='timeout')
        result = self._run(allowlist, timeout=1)
        self.assertEqual(result['items'][0]['state'], 'running')
        child_pid = int(self.child_pid.read_text())
        child_stat = Path(f'/proc/{child_pid}/stat')
        child_alive = True
        for _ in range(20):
            try:
                os.kill(child_pid, 0)
                # A container's PID 1 may leave an already exited child unreaped.
                if child_stat.is_file() and child_stat.read_text().rsplit(')', 1)[1].split()[0] == 'Z':
                    child_alive = False
                    break
            except (ProcessLookupError, FileNotFoundError):
                child_alive = False
                break
            time.sleep(0.05)
        self.assertFalse(child_alive, 'adapter process group left a child running')
        modes = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
        self.assertEqual(modes, ['apply'])
        self._attach_target_receipt()
        result = self._run(allowlist, timeout=1)
        self.assertEqual(result['items'][0]['state'], 'verified')
        modes = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
        self.assertEqual(modes, ['apply', 'reconcile'])

    def test_worker_inherits_host_lock_after_cli_process_is_killed(self):
        allowlist, _ = self._fixture(behavior='timeout')
        args = [sys.executable, str(ROOT / 'tools/gateway_rollout.py'),
                '--registry', str(self.registry_path), '--allowlist', str(allowlist),
                '--pilot-state', str(self.pilot_state), '--operations-root', str(self.operations_root),
                '--evidence-root', str(self.evidence_root), self.operation_id]
        cli = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not self.invocations.exists():
                time.sleep(0.05)
            self.assertTrue(self.invocations.exists(), 'adapter subprocess did not start')
            call = json.loads(self.invocations.read_text().splitlines()[0])
            worker_pid = call['worker_pid']
            cli.kill()
            cli.communicate(timeout=2)
            retry = subprocess.run(args, capture_output=True, text=True, timeout=5)
            self.assertEqual(retry.returncode, 3)
            calls = [json.loads(line)['mode'] for line in self.invocations.read_text().splitlines()]
            self.assertEqual(calls, ['apply'])
            # The adapter process group still owns the passed lock fd, even though
            # the CLI process holding the original fd was killed.
            os.killpg(worker_pid, signal.SIGKILL)
        finally:
            if cli.poll() is None:
                cli.kill()
                cli.communicate(timeout=2)
            try:
                call = json.loads(self.invocations.read_text().splitlines()[0])
                os.killpg(call['worker_pid'], signal.SIGKILL)
            except (OSError, ValueError, IndexError, json.JSONDecodeError):
                pass

    def test_changed_adapter_hash_is_rejected_before_claim(self):
        allowlist, executable = self._fixture()
        executable.write_text(executable.read_text() + '\n# changed after approval\n')
        with self.assertRaises(rollout_module.RolloutCliError):
            self._run(allowlist)
        self.assertEqual(self.registry.get_rollout(self.operation_id)['items'][0]['state'], 'pending')
        self.assertFalse(self.invocations.exists())

    def test_allowlist_requires_current_user_private_file_and_directory(self):
        allowlist, _ = self._fixture()
        allowlist.chmod(0o644)
        with self.assertRaises(rollout_module.RolloutCliError):
            self._run(allowlist)
        self.assertEqual(self.registry.get_rollout(self.operation_id)['items'][0]['state'], 'pending')
        allowlist.chmod(0o600)
        self.state.chmod(0o755)
        with self.assertRaises(rollout_module.RolloutCliError):
            self._run(allowlist)
        self.state.chmod(0o700)

    def test_symlink_or_changed_adapter_is_rejected_before_claim(self):
        allowlist, executable = self._fixture()
        alias = self.root / 'adapter-link'
        alias.symlink_to(executable)
        value = json.loads(allowlist.read_text())
        value['targets'][f'{self.site}/{self.gateway}']['executable'] = str(alias)
        value['targets'][f'{self.site}/{self.gateway}']['sha256'] = hashlib.sha256(executable.read_bytes()).hexdigest()
        allowlist.write_text(json.dumps(value))
        with self.assertRaises(rollout_module.RolloutCliError):
            self._run(allowlist)
        self.assertEqual(self.registry.get_rollout(self.operation_id)['items'][0]['state'], 'pending')
        self.assertFalse(self.invocations.exists())


if __name__ == '__main__':
    unittest.main()
