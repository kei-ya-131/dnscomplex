"""Unit tests for the private, opt-in VM operation interruption seam."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('vm_fault_hold', ROOT/'tools/vm_fault_hold.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class VmFaultHoldTest(unittest.TestCase):
    def setUp(self):
        self.target = {'operation_id': 'a'*32, 'action': 'set-update-time',
                       'checkpoint': 'prepared'}

    def test_only_holds_after_real_prepare_return_for_exact_operation(self):
        self.assertEqual(mod.checkpoint_for('prepare', 'return', {'oid': 'a'*32}, self.target), 'prepared')
        for function, event, local in (
                ('prepare', 'call', {'oid': 'a'*32}),
                ('manager', 'return', {'args': ('/var/lib/dnscomplex-operations/'+'b'*32,)}),
                ('prepare', 'return', {'oid': 'b'*32})):
            with self.subTest(function=function, event=event, local=local):
                self.assertIsNone(mod.checkpoint_for(function, event, local, self.target))

    def test_precommit_requires_successful_postcheck_for_same_real_operation(self):
        target = dict(self.target, checkpoint='precommit')
        valid = {'args': ('/var/lib/dnscomplex-operations/'+'a'*32,),
                 'function': 'operation_postcheck_cmd', 'return': 0}
        self.assertEqual(mod.checkpoint_for('manager', 'return', valid, target), 'precommit')
        for changes in ({'function': 'operation_dispatch_cmd'}, {'return': 1}):
            with self.subTest(changes=changes):
                self.assertIsNone(mod.checkpoint_for('manager', 'return', dict(valid, **changes), target))
        self.assertIsNone(mod.checkpoint_for('manager', 'return',
                                             dict(valid, args=('/var/lib/dnscomplex-operations/'+'b'*32,)), target))

    def test_sitecustomize_pins_helper_and_pauses_only_once_after_verified_journal(self):
        source = mod.render_sitecustomize()
        for required in ("frame.f_globals.get('__file__') != HELPER",
                         "target.get('helper_sha256') != HELPER_SHA256",
                         "frame.f_code.co_name == 'prepare'",
                         "frame.f_code.co_name == 'manager'",
                         "local.get('function') == 'operation_postcheck_cmd'",
                         "record.get('phase') != 'prepared'",
                         "record.get('phase') != 'applying'",
                         "helper.tree_digest(Path(path)) != digest",
                         "signal.SIGSTOP", 'TRIGGERED = True'):
            with self.subTest(required=required):
                self.assertIn(required, source)

    def test_generated_hook_stops_live_helper_after_durable_prepared_journal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)/'hold'; root.mkdir(mode=0o700)
            helper = Path(td)/'helper.py'
            oid = 'a'*32
            helper.write_text(
                'import json, sys\nfrom pathlib import Path\n'
                f'OID={oid!r}\nRESTORE=Path({str(root / "restore")!r})\nRESTORE.mkdir()\n'
                'def record(oid): return {"id":oid,"action":"set-update-time","phase":"prepared"}\n'
                'def tree_digest(path): return "unused"\n'
                'def prepare(oid):\n'
                '    (RESTORE/("transaction.op."+oid)).mkdir()\n'
                'prepare(OID)\nprint("continued-after-hold")\n')
            hook = (mod.render_sitecustomize()
                    .replace("'/run/dnscomplex-acceptance-hold'", repr(str(root)))
                    .replace("'/usr/local/libexec/dnscomplex-operation'", repr(str(helper))))
            (root/'sitecustomize.py').write_text(hook)
            target = {'operation_id':oid,'action':'set-update-time','checkpoint':'prepared',
                      'helper_sha256':hashlib.sha256(helper.read_bytes()).hexdigest()}
            (root/'target.json').write_text(json.dumps(target))
            env = dict(os.environ, PYTHONPATH=str(root))
            process = subprocess.Popen([sys.executable, str(helper)], env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                marker = root/'held.json'
                deadline = time.monotonic()+5
                while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(marker.exists(), process.stderr.read() if process.poll() is not None else 'hook did not hold')
                self.assertEqual(json.loads(marker.read_text())['checkpoint'], 'prepared')
                self.assertIsNone(process.poll(), 'helper must remain stopped at checkpoint')
                os.kill(process.pid, signal.SIGCONT)
                stdout, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertIn('continued-after-hold', stdout)
            finally:
                if process.poll() is None:
                    os.kill(process.pid, signal.SIGCONT)
                    process.kill()
                    process.wait(timeout=5)

    def test_generated_hook_stops_after_real_mutation_and_successful_postcheck(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)/'hold'; root.mkdir(mode=0o700)
            config = Path(td)/'config.env'; config.write_text('old=1\n')
            operations = Path(td)/'operations'; operations.mkdir()
            restore = Path(td)/'restore'; restore.mkdir()
            oid = 'b'*32
            (restore/('transaction.op.'+oid)).mkdir()
            helper = Path(td)/'helper.py'
            helper.write_text(
                'import hashlib\nfrom pathlib import Path\n'
                f'OID={oid!r}\nCONFIG=Path({str(config)!r})\n'
                f'OPERATIONS=Path({str(operations)!r})\nRESTORE=Path({str(restore)!r})\n'
                'BEFORE=hashlib.sha256(CONFIG.read_bytes()).hexdigest()\n'
                'def record(oid): return {"id":oid,"action":"set-update-time","phase":"applying",'
                '"snapshots":{str(CONFIG):BEFORE}}\n'
                'def tree_digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()\n'
                'def manager(function,*args,lock_fd=None): return 0\n'
                'def worker(oid):\n'
                '    CONFIG.write_text("new=2\\n")\n'
                '    assert manager("operation_postcheck_cmd",OPERATIONS/oid,"set-update-time")==0\n'
                'worker(OID)\nprint("continued-after-hold")\n')
            hook = (mod.render_sitecustomize()
                    .replace("'/run/dnscomplex-acceptance-hold'", repr(str(root)))
                    .replace("'/usr/local/libexec/dnscomplex-operation'", repr(str(helper))))
            (root/'sitecustomize.py').write_text(hook)
            target = {'operation_id':oid,'action':'set-update-time','checkpoint':'precommit',
                      'helper_sha256':hashlib.sha256(helper.read_bytes()).hexdigest()}
            (root/'target.json').write_text(json.dumps(target))
            env = dict(os.environ, PYTHONPATH=str(root))
            process = subprocess.Popen([sys.executable, str(helper)], env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                marker = root/'held.json'
                deadline = time.monotonic()+5
                while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(marker.exists(), process.stderr.read() if process.poll() is not None else 'hook did not hold')
                self.assertEqual(json.loads(marker.read_text())['checkpoint'], 'precommit')
                self.assertEqual(config.read_text(), 'new=2\n')
                self.assertIsNone(process.poll(), 'helper must remain stopped before commit marker')
                os.kill(process.pid, signal.SIGCONT)
                stdout, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertIn('continued-after-hold', stdout)
            finally:
                if process.poll() is None:
                    os.kill(process.pid, signal.SIGCONT)
                    process.kill()
                    process.wait(timeout=5)

    def test_invalid_or_conflicting_checkpoint_configuration_is_rejected(self):
        self.assertIsNone(mod.checkpoint_for('prepare', 'return', {'oid': 'b'*32}, self.target))
        self.assertIsNone(mod.checkpoint_for('manager', 'return', {'args': ('bad',),
                                                                   'function': 'operation_dispatch_cmd',
                                                                   'return': 0},
                                             dict(self.target, checkpoint='precommit')))


if __name__ == '__main__':
    unittest.main()
