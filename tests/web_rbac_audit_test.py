#!/usr/bin/env python3
"""Local SQLite identity boundary, using real password hashing and sessions."""
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1]/'tools/web_identity.py'
identity = None
if SCRIPT.exists():
    spec = importlib.util.spec_from_file_location('web_identity', SCRIPT)
    identity = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(identity)


class WebIdentityBoundary(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(identity, 'local identity backend is missing')
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'identity/accounts.sqlite3'
        self.now = 1000000000
        self.store = identity.IdentityStore(self.path, session_ttl=60, clock=lambda: self.now)

    def admin(self):
        self.store.bootstrap_admin('admin', 'fixture-admin-password', console=True)
        return self.store.login('admin', 'fixture-admin-password')['token']

    def test_bootstrap_requires_console_and_can_never_overwrite_existing_accounts(self):
        self.assertFalse(self.store.has_users())
        self.assertFalse(self.store.is_initialized())
        with self.assertRaises(identity.AccessDenied):
            self.store.bootstrap_admin('admin', 'fixture-admin-password')
        token = self.admin()
        self.assertTrue(self.store.is_initialized())
        with self.assertRaises(identity.IdentityError):
            self.store.bootstrap_admin('other', 'fixture-other-password', console=True)
        self.assertEqual(self.store.authenticate(token)['role'], 'admin')

    def test_password_hash_is_salted_bounded_and_rejects_untrusted_cost_parameters(self):
        first = identity.hash_password('fixture-admin-password')
        second = identity.hash_password('fixture-admin-password')
        self.assertNotEqual(first, second)
        self.assertNotIn('fixture-admin-password', first)
        self.assertTrue(identity.verify_password('fixture-admin-password', first))
        self.assertFalse(identity.verify_password('wrong-password', first))
        with self.assertRaises(identity.IdentityError):
            identity.hash_password('x'*1025)
        malformed = first.replace('$32768$', '$1073741824$')
        start = time.monotonic()
        self.assertFalse(identity.verify_password('fixture-admin-password', malformed))
        self.assertLess(time.monotonic()-start, .5)

    def test_database_and_directory_are_private_and_store_no_plain_password_or_token(self):
        token = self.admin()
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)
        material = self.path.read_bytes()
        self.assertNotIn(b'fixture-admin-password', material)
        self.assertNotIn(token.encode(), material)
        reopened = identity.IdentityStore(self.path, clock=lambda: self.now)
        self.assertEqual(reopened.authenticate(token)['username'], 'admin')

    def test_unsafe_database_paths_and_existing_permissive_files_are_rejected(self):
        shared = Path(self.tmp.name)/'shared'
        shared.mkdir()
        shared.chmod(0o755)
        with self.assertRaises(identity.IdentityError):
            identity.IdentityStore(shared/'accounts.db')
        target = Path(self.tmp.name)/'target'; target.write_text('not sqlite')
        target.chmod(0o600)
        link = self.path.parent/'link.db'; link.symlink_to(target)
        with self.assertRaises(identity.IdentityError):
            identity.IdentityStore(link)
        self.path.chmod(0o644)
        with self.assertRaises(identity.IdentityError):
            identity.IdentityStore(self.path)

    def test_sqlite_path_punctuation_does_not_select_a_different_database(self):
        path = self.path.parent/'identity #tenant?.db'
        store = identity.IdentityStore(path)
        store.bootstrap_admin('admin', 'fixture-admin-password', console=True)
        self.assertTrue(store.is_initialized())
        self.assertTrue(path.exists())
        with sqlite3.connect(path) as db:
            self.assertEqual(db.execute('SELECT username FROM users').fetchone()[0], 'admin')

    def test_console_bootstrap_accepts_utf8_password_without_argv_or_output_secrets(self):
        password = '測試fixture-password'
        output = io.StringIO()
        with patch.object(sys, 'argv', ['web_identity.py', '--db', str(self.path)]), \
                patch.object(identity.os, 'isatty', return_value=True), \
                patch.object(identity.getpass, 'getpass', side_effect=[password, password]), \
                patch('sys.stdout', output):
            identity.main()
        self.assertNotIn(password, output.getvalue())
        self.assertIsNotNone(self.store.login('admin', password))

    def test_console_reset_requires_explicit_console_and_an_existing_active_account(self):
        self.admin()
        with self.assertRaises(identity.AccessDenied):
            self.store.reset_password_from_console('admin', 'fixture-reset-password')
        with self.assertRaises(identity.IdentityError):
            self.store.reset_password_from_console('missing', 'fixture-reset-password', console=True)
        self.store.create_user(self.store.login('admin', 'fixture-admin-password')['token'],
                               'observer', 'fixture-view-password', 'viewer')
        admin = self.store.login('admin', 'fixture-admin-password')['token']
        self.store.update_user(admin, 'observer', disabled=True)
        with self.assertRaises(identity.IdentityError):
            self.store.reset_password_from_console('observer', 'fixture-reset-password', console=True)
        self.assertIsNone(self.store.login('observer', 'fixture-reset-password'))

    def test_console_reset_recovers_last_admin_revokes_all_sessions_and_audits_no_values(self):
        first = self.admin()
        second = self.store.login('admin', 'fixture-admin-password')['token']
        recovered = self.store.reset_password_from_console('admin', 'fixture-reset-password', console=True)
        self.assertEqual(recovered['role'], 'admin')
        self.assertFalse(recovered['disabled'])
        self.assertIsNone(self.store.authenticate(first))
        self.assertIsNone(self.store.authenticate(second))
        self.assertIsNone(self.store.login('admin', 'fixture-admin-password'))
        reopened = identity.IdentityStore(self.path, clock=lambda: self.now)
        session = reopened.login('admin', 'fixture-reset-password')
        self.assertIsNotNone(session)
        events = reopened.list_audit(session['token'])
        resets = [event for event in events if event['action'] == 'console-password-reset']
        self.assertEqual(len(resets), 1)
        self.assertEqual(resets[0]['actor'], 'console:'+str(os.geteuid()))
        self.assertEqual(resets[0]['details'], {'target_username': 'admin', 'changed_fields': ['password']})
        self.assertNotIn(b'fixture-reset-password', self.path.read_bytes())

    def test_console_cli_reset_does_not_rebootstrap_or_use_legacy_config(self):
        first = self.admin()
        password = '重設fixture-password'
        output = io.StringIO()
        with patch.object(sys, 'argv', ['web_identity.py', '--db', str(self.path), '--username', 'admin', '--reset-password']), \
                patch.object(identity.os, 'isatty', return_value=True), \
                patch.object(identity.getpass, 'getpass', side_effect=[password, password]), \
                patch('sys.stdout', output):
            identity.main()
        self.assertIsNone(self.store.authenticate(first))
        self.assertIsNotNone(self.store.login('admin', password))
        self.assertNotIn(password, output.getvalue())

    def test_console_cli_reset_without_a_terminal_cannot_change_credentials(self):
        first = self.admin()
        with patch.object(sys, 'argv', ['web_identity.py', '--db', str(self.path), '--reset-password']), \
                patch.object(identity.os, 'isatty', return_value=False), \
                patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
            identity.main()
        self.assertIsNotNone(self.store.authenticate(first))
        self.assertIsNotNone(self.store.login('admin', 'fixture-admin-password'))

    def test_opaque_sessions_expire_at_fixed_deadline_and_logout_persists(self):
        token = self.admin()
        again = self.store.login('admin', 'fixture-admin-password')['token']
        self.assertNotEqual(token, again)
        self.now += 59
        self.assertIsNotNone(self.store.authenticate(token))
        self.now += 1
        self.assertIsNone(self.store.authenticate(token))
        self.assertIsNone(self.store.authenticate(again))
        fresh = self.store.login('admin', 'fixture-admin-password')['token']
        self.assertTrue(self.store.logout(fresh))
        reopened = identity.IdentityStore(self.path, clock=lambda: self.now)
        self.assertIsNone(reopened.authenticate(fresh))
        self.assertFalse(self.store.logout(fresh))

    def test_failed_login_does_not_issue_session_or_reveal_password(self):
        self.admin()
        self.assertIsNone(self.store.login('admin', 'bad-password'))
        self.assertIsNone(self.store.login('missing', 'bad-password'))
        self.assertIsNone(self.store.authenticate('not-a-token'))

    def test_viewer_and_operator_capabilities_do_not_gain_global_or_admin_writes(self):
        admin = self.admin()
        self.store.create_user(admin, 'observer', 'fixture-view-password', 'viewer')
        self.store.create_user(admin, 'operator', 'fixture-op-password', 'operator', profiles=['ai'])
        viewer = self.store.login('observer', 'fixture-view-password')['token']
        operator = self.store.login('operator', 'fixture-op-password')['token']
        for token in (viewer, operator, admin):
            for capability in (identity.CAP_READ, identity.CAP_DIAGNOSTICS):
                self.assertIsNotNone(self.store.authorize(token, capability))
        self.assertEqual(self.store.authorize(operator, identity.CAP_OPERATE, profile='ai')['role'], 'operator')
        for capability in (identity.CAP_MANAGE_USERS, identity.CAP_MANAGE_SETTINGS,
                           identity.CAP_DOWNLOAD_SUPPORT, identity.CAP_READ_AUDIT):
            self.assertIsNotNone(self.store.authorize(admin, capability))
            for token in (viewer, operator):
                with self.assertRaises(identity.AccessDenied):
                    self.store.authorize(token, capability, profile='ai')
        for token, profile in ((viewer, 'ai'), (operator, 'cn'), (operator, None)):
            with self.assertRaises(identity.AccessDenied):
                self.store.authorize(token, identity.CAP_OPERATE, profile=profile)
        self.assertIsNotNone(self.store.authorize(admin, identity.CAP_OPERATE))
        with self.assertRaises(identity.AccessDenied):
            self.store.authorize(admin, 'unrecognized-capability')

    def test_account_management_enforces_admin_at_the_database_boundary(self):
        admin = self.admin()
        self.store.create_user(admin, 'observer', 'fixture-view-password', 'viewer')
        viewer = self.store.login('observer', 'fixture-view-password')['token']
        for action in (lambda: self.store.create_user(viewer, 'newadmin', 'fixture-new-password', 'admin'),
                       lambda: self.store.update_user(viewer, 'observer', role='admin'),
                       lambda: self.store.delete_user(viewer, 'admin'),
                       lambda: self.store.list_users(viewer)):
            with self.assertRaises(identity.AccessDenied):
                action()
        users = self.store.list_users(admin)
        self.assertEqual({user['username'] for user in users}, {'admin', 'observer'})
        self.assertNotIn('password', json.dumps(users))

    def test_role_password_and_disable_changes_revoke_all_existing_user_sessions(self):
        admin = self.admin()
        self.store.create_user(admin, 'operator', 'fixture-op-password', 'operator', profiles=['ai'])
        first = self.store.login('operator', 'fixture-op-password')['token']
        second = self.store.login('operator', 'fixture-op-password')['token']
        self.store.update_user(admin, 'operator', profiles=['cn'])
        self.assertIsNone(self.store.authenticate(first)); self.assertIsNone(self.store.authenticate(second))
        first = self.store.login('operator', 'fixture-op-password')['token']
        self.store.update_user(admin, 'operator', password='fixture-new-password')
        self.assertIsNone(self.store.authenticate(first))
        self.assertIsNone(self.store.login('operator', 'fixture-op-password'))
        fresh = self.store.login('operator', 'fixture-new-password')['token']
        self.store.update_user(admin, 'operator', disabled=True)
        self.assertIsNone(self.store.authenticate(fresh))
        self.assertIsNone(self.store.login('operator', 'fixture-new-password'))

    def test_last_enabled_admin_cannot_be_removed_disabled_or_demoted(self):
        admin = self.admin()
        for change in ({'role': 'viewer'}, {'disabled': True}):
            with self.assertRaises(identity.IdentityError):
                self.store.update_user(admin, 'admin', **change)
        with self.assertRaises(identity.IdentityError):
            self.store.delete_user(admin, 'admin')
        self.assertEqual(self.store.authenticate(admin)['role'], 'admin')

    def test_concurrent_admin_removals_leave_one_enabled_administrator(self):
        first = self.admin()
        self.store.create_user(first, 'second', 'fixture-other-password', 'admin')
        second = self.store.login('second', 'fixture-other-password')['token']
        barrier = threading.Barrier(2); results = []
        def remove(token, name):
            barrier.wait()
            try:
                self.store.delete_user(token, name)
                results.append('deleted')
            except identity.IdentityError:
                results.append('denied')
        threads = [threading.Thread(target=remove, args=(first, 'second')),
                   threading.Thread(target=remove, args=(second, 'admin'))]
        for thread in threads: thread.start()
        for thread in threads: thread.join(10)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertCountEqual(results, ['deleted', 'denied'])
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM users WHERE role='admin' AND disabled=0").fetchone()[0], 1)

    def test_audit_links_actor_and_operation_but_discards_secret_values(self):
        admin = self.admin()
        self.store.create_user(admin, 'operator', 'fixture-op-password', 'operator', profiles=['ai'])
        operator = self.store.login('operator', 'fixture-op-password')['token']
        operation_id = 'a'*32
        self.store.record_audit(operator, operation_id, 'set-ipsec', profile='ai', outcome='queued', details={
            'password': 'MUST-NOT-BE-STORED', 'uri': 'socks://hidden-user:hidden-password@localhost',
            'token': operator, 'changed_fields': ['AI_IPSEC_PASSWORD', 'AI_IPSEC_USERNAME'],
            'before': {'password': 'BEFORE-SECRET'}, 'after': {'password': 'AFTER-SECRET'}})
        rows = self.store.list_audit(admin, operation_id=operation_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['actor'], 'operator')
        self.assertEqual(rows[0]['operation_id'], operation_id)
        self.assertEqual(rows[0]['profile'], 'ai')
        self.assertEqual(rows[0]['outcome'], 'queued')
        self.assertEqual(rows[0]['details']['changed_fields'], ['AI_IPSEC_PASSWORD', 'AI_IPSEC_USERNAME'])
        material = self.path.read_bytes()
        for secret in (b'MUST-NOT-BE-STORED', b'hidden-password', b'BEFORE-SECRET', b'AFTER-SECRET', operator.encode()):
            self.assertNotIn(secret, material)
        with self.assertRaises(identity.AccessDenied):
            self.store.list_audit(operator)
        with self.assertRaises(identity.AccessDenied):
            self.store.record_audit(operator, 'b'*32, 'set-ipsec', profile='cn')

    def test_audit_retention_is_ninety_days_and_query_is_bounded(self):
        admin = self.admin()
        self.store.record_audit(admin, 'a'*32, 'config', outcome='queued')
        self.now += 90*86400-1
        admin = self.store.login('admin', 'fixture-admin-password')['token']
        self.assertEqual(len(self.store.list_audit(admin, operation_id='a'*32)), 1)
        self.now += 1
        self.assertEqual(self.store.list_audit(admin, operation_id='a'*32), [])
        with self.assertRaises(identity.IdentityError):
            self.store.list_audit(admin, limit=1001)

    def test_invalid_roles_profiles_and_duplicate_names_are_rejected(self):
        admin = self.admin()
        for role, profiles in (('owner', []), ('operator', []), ('operator', ['all']), ('viewer', ['ai'])):
            with self.assertRaises(identity.IdentityError):
                self.store.create_user(admin, 'newuser', 'fixture-new-password', role, profiles=profiles)
        with self.assertRaises(identity.IdentityError):
            self.store.create_user(admin, 'ADMIN', 'fixture-new-password', 'viewer')

    def test_malformed_json_types_are_denied_without_internal_type_errors(self):
        admin = self.admin()
        for role, profiles in (([], []), ({}, []), ('operator', {})):
            with self.assertRaises(identity.IdentityError):
                self.store.create_user(admin, 'newuser', 'fixture-new-password', role, profiles=profiles)
        for capability, profile in (([], None), (identity.CAP_OPERATE, [])):
            with self.assertRaises(identity.AccessDenied):
                self.store.authorize(admin, capability, profile=profile)
        with self.assertRaises(identity.IdentityError):
            self.store.record_audit(admin, 'a'*32, [])


if __name__ == '__main__':
    unittest.main()
