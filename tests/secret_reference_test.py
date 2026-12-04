#!/usr/bin/env python3
"""Secret references survive normal installer, update, export and recovery paths."""
import importlib.util
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


class SecretReferences(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / 'host'
        self.config = self.root / 'legacy.env'
        values = {
            'AI_IPSEC_USERNAME': "canary-ai-user's",
            'AI_IPSEC_PASSWORD': 'canary-ai-password',
            'CN_IPSEC_USERNAME': 'canary-cn-user',
            'CN_IPSEC_PASSWORD': 'canary-cn-password',
            'DNSCOMPLEX_WEB_PASSWORD': 'canary-web-password',
            'AI_XRAY_URI': 'trojan://canary-xray-password@fixture.example:443',
        }
        self.canaries = values
        self.config.write_text((ROOT / 'examples/routeros-policy.config.env').read_text() + '\n' +
                               ''.join(f'{key}={shlex.quote(value)}\n' for key, value in values.items()))

    def render(self, config=None):
        result = subprocess.run(['bash', str(ROOT / 'install.sh'), '--dry-run', '--config', str(config or self.config)],
                                env=dict(os.environ, DNSCOMPLEX_ROOT=str(self.output)),
                                capture_output=True, text=True, timeout=35)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.output / 'etc/dnscomplex/config.env'

    def module(self):
        path = ROOT / 'tools/secret_store.py'
        self.assertTrue(path.is_file(), 'one shared secret-store implementation is required')
        spec = importlib.util.spec_from_file_location('dnscomplex_secret_test', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_standalone_and_embedded_secret_helpers_have_identical_source(self):
        expected = (ROOT / 'tools/secret_store.py').read_text().rstrip('\n')
        parts = (ROOT / 'install.sh').read_text().split("  cat <<'DNSCOMPLEX_SECRET_MODULE'\n")
        self.assertEqual(len(parts), 3)
        for part in parts[1:]:
            self.assertEqual(part.split('\nDNSCOMPLEX_SECRET_MODULE\n', 1)[0], expected)

    def test_normal_installer_migrates_legacy_values_without_reentry(self):
        config = self.render()
        module = self.module()
        parsed = module.parse_literal_config(config.read_text())
        for key, value in self.canaries.items():
            with self.subTest(key=key):
                self.assertTrue(parsed[key].startswith('secret://' + key + '/'))
                self.assertNotIn(value, config.read_text())
        actual = module.resolve_config(parsed, config.parent / 'secrets')
        self.assertTrue(all(actual[key] == value for key, value in self.canaries.items()))
        store = config.parent / 'secrets'
        self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o700)
        self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in store.iterdir()))
        swan = (self.output / 'etc/swanctl/swanctl.conf').read_text()
        self.assertIn('canary-ai-password', swan)
        self.assertNotIn('secret://', swan)
        xray = (self.output / 'usr/local/etc/xray/config.json').read_text()
        self.assertIn('canary-xray-password', xray)
        self.assertNotIn('secret://', xray)
        before = config.read_bytes()
        self.render(config)
        self.assertEqual(config.read_bytes(), before, 'migration must reuse immutable references on reinstall')

    def test_runtime_rotation_retains_old_references_for_private_restore(self):
        config = self.render()
        module = self.module()
        before = config.read_bytes()
        original = module.parse_literal_config(before.decode())
        manager = self.output / 'usr/local/sbin/dnscomplex'
        result = subprocess.run(['bash', '-ec', 'source "$1"; need_root() { :; }; load_config; '
                                 'AI_IPSEC_PASSWORD=$2; write_config_cmd; load_config; '
                                 '[[ "$AI_IPSEC_PASSWORD" == "$2" ]]', '_', str(manager), 'canary-rotated-ai-password'],
                                env=dict(os.environ, DNSCOMPLEX_FS_ROOT=str(self.output)),
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        changed = module.parse_literal_config(config.read_text())
        self.assertNotEqual(original['AI_IPSEC_PASSWORD'], changed['AI_IPSEC_PASSWORD'])
        for key in self.canaries.keys() - {'AI_IPSEC_PASSWORD'}:
            self.assertEqual(original[key], changed[key])
        self.assertNotIn('canary-rotated-ai-password', config.read_text())
        config.write_bytes(before)
        effective = module.resolve_config(module.parse_literal_config(config.read_text()), config.parent / 'secrets')
        self.assertEqual(effective['AI_IPSEC_PASSWORD'], self.canaries['AI_IPSEC_PASSWORD'])

    def test_reference_validation_rejects_cross_field_and_symlink(self):
        module = self.module()
        store = self.root / 'secrets'
        reference = module.persist_value(store, 'AI_IPSEC_PASSWORD', 'canary-private')
        with self.assertRaises(module.SecretError):
            module.resolve_config({'CN_IPSEC_PASSWORD': reference}, store)
        target = next(store.iterdir())
        elsewhere = self.root / 'outside'
        target.rename(elsewhere)
        target.symlink_to(elsewhere)
        with self.assertRaises(module.SecretError):
            module.resolve_config({'AI_IPSEC_PASSWORD': reference}, store)

    def test_private_recovery_archive_restores_references_and_values(self):
        config = self.render()
        module = self.module()
        archive = self.root / 'private-recovery.tar.gz'
        manager = self.output / 'usr/local/sbin/dnscomplex'
        result = subprocess.run(['bash', '-ec', 'source "$1"; need_root() { :; }; '
                                 'acquire_maintenance_lock() { :; }; load_config; backup_cmd "$2"',
                                 '_', str(manager), str(archive)],
                                env=dict(os.environ, DNSCOMPLEX_FS_ROOT=str(self.output)),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
        recovered = self.root / 'recovered'
        recovered.mkdir()
        with tarfile.open(archive, 'r:gz') as backup:
            names = backup.getnames()
            self.assertIn('./etc/dnscomplex/config.env', names)
            self.assertTrue(any(name.startswith('./etc/dnscomplex/secrets/') for name in names))
        subprocess.run(['tar', '-xzf', str(archive), '-C', str(recovered)], check=True,
                       capture_output=True, timeout=10)
        restored = recovered / 'etc/dnscomplex/config.env'
        actual = module.resolve_config(module.read_config(restored), restored.parent / 'secrets')
        for key, value in self.canaries.items():
            self.assertEqual(actual[key], value)
        self.assertEqual(stat.S_IMODE((restored.parent / 'secrets').stat().st_mode), 0o700)
        self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600
                            for path in (restored.parent / 'secrets').iterdir()))
        # Linux also traverses the real transaction/recovery helper. Portable
        # archive checks above still run on development hosts without flock.
        if sys.platform.startswith('linux') and shutil.which('flock'):
            script = '''source "$1"
need_root() { :; }; acquire_maintenance_lock() { :; }
load_config
AI_IPSEC_PASSWORD=rotated-for-restore-check
write_config_cmd
restore_cmd "$2"
load_config
[[ "$AI_IPSEC_PASSWORD" == canary-ai-password ]]
'''
            result = subprocess.run(['bash', '-ec', script, '_', str(manager), str(archive)],
                                    env=dict(os.environ, DNSCOMPLEX_FS_ROOT=str(self.output)),
                                    capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_general_exports_and_redactor_do_not_expose_resolved_secrets(self):
        config = self.render()
        module = self.module()
        candidate_path = self.output / 'usr/local/lib/dnscomplex-config'
        code = '''import sys
sys.path.insert(0,sys.argv[1])
from candidate import ALLOWED_KEYS,load_effective_config
values=load_effective_config(sys.argv[2],ALLOWED_KEYS)
assert values['AI_IPSEC_PASSWORD']=='canary-ai-password'
assert values['DNSCOMPLEX_WEB_PASSWORD']=='canary-web-password'
'''
        actual = subprocess.run([sys.executable, '-c', code, str(candidate_path), str(config)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        redactor = self.output / 'usr/local/lib/dnscomplex-redact/redact.py'
        source = ' '.join(self.canaries.values())
        redacted = subprocess.run([sys.executable, str(redactor), '--config', str(config)],
                                  input=source, capture_output=True, text=True, timeout=10)
        self.assertEqual(redacted.returncode, 0, redacted.stderr)
        for value in self.canaries.values():
            self.assertNotIn(value, redacted.stdout)
        manager = self.output / 'usr/local/sbin/dnscomplex'
        exported = subprocess.run(['bash', str(manager), 'render-config'],
                                  env=dict(os.environ, DNSCOMPLEX_FS_ROOT=str(self.output)),
                                  capture_output=True, text=True, timeout=10)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        for value in self.canaries.values():
            self.assertNotIn(value, exported.stdout)
        self.assertFalse(any(value in config.read_text() for value in self.canaries.values()))

    def test_loaded_secrets_are_kept_out_of_unrelated_child_environments(self):
        self.render()
        manager = self.output / 'usr/local/sbin/dnscomplex'
        script = '''source "$1"
load_config
[[ "$AI_IPSEC_PASSWORD" == canary-ai-password ]]
python3 -c 'import os; assert "AI_IPSEC_PASSWORD" not in os.environ; assert "DNSCOMPLEX_WEB_PASSWORD" not in os.environ'
'''
        result = subprocess.run(['bash', '-ec', script, '_', str(manager)],
                                env=dict(os.environ, DNSCOMPLEX_FS_ROOT=str(self.output),
                                         AI_IPSEC_PASSWORD='canary-inherited', DNSCOMPLEX_WEB_PASSWORD='canary-inherited'),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_secret_store_refuses_public_directory_and_files(self):
        module = self.module()
        store = self.root / 'private'
        reference = module.persist_value(store, 'AI_IPSEC_PASSWORD', 'canary-value')
        store.chmod(0o755)
        with self.assertRaises(module.SecretError):
            module.resolve_config({'AI_IPSEC_PASSWORD': reference}, store)

        store.chmod(0o700)
        next(store.iterdir()).chmod(0o644)
        with self.assertRaises(module.SecretError):
            module.resolve_config({'AI_IPSEC_PASSWORD': reference}, store)

    def test_failed_reference_publication_keeps_original_and_cleans_new_values(self):
        module = self.module()
        config = self.root / 'config.env'
        config.write_text("AI_IPSEC_PASSWORD='new-secret-for-failure'\n")
        config.chmod(0o600)
        before = config.read_bytes()
        store = self.root / 'secrets'
        files_before = set(self.root.iterdir())
        with patch.object(module.os, 'replace', side_effect=OSError('synthetic publication failure')):
            with self.assertRaises(OSError):
                module.migrate_config(config, store)
        self.assertEqual(config.read_bytes(), before)
        self.assertEqual(list(store.iterdir()), [], 'failed migration leaked unreferenced secret files')
        self.assertEqual(set(self.root.iterdir()), files_before | {store})


if __name__ == '__main__':
    unittest.main()
