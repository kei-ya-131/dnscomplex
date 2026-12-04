#!/usr/bin/env python3
"""Role enforcement through the emitted Web application's ordinary HTTP routes."""
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

from web_operation_contract_test import web_module

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from web_identity import IdentityStore


class RoleHTTP(unittest.TestCase):
    def test_profiles_and_admin_routes_are_authorized_on_server(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            web = web_module(root)
            store = IdentityStore(root / 'auth' / 'identity.sqlite3')
            store.bootstrap_admin('administrator', 'fixture-admin-password', console=True)
            admin = store.login('administrator', 'fixture-admin-password')['token']
            store.create_user(admin, 'view', 'fixture-reader-pass', 'viewer')
            store.create_user(admin, 'operate', 'fixture-operator-pass', 'operator', ('ai',))
            viewer = store.login('view', 'fixture-reader-pass')['token']
            operator = store.login('operate', 'fixture-operator-pass')['token']
            web.identity_store = lambda: store
            web.parse_config = lambda: {'DNSCOMPLEX_WEB_PASSWORD': 'old-legacy-password'}
            submitted = []
            web.operation_submit = lambda action, payload, **meta: submitted.append((action, payload, meta)) or {'ok': None}
            server = web.BoundedHTTPServer(('127.0.0.1', 0), web.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def request(method, path, token, payload=None):
                conn = HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                try:
                    conn.request(method, path, body=json.dumps(payload) if payload is not None else None,
                                 headers={'Cookie': f'dnscomplex_session={token}', 'Content-Type': 'application/json'})
                    response = conn.getresponse()
                    response.read()
                    return response.status
                finally:
                    conn.close()

            try:
                self.assertEqual(request('GET', '/api/ui/summary', viewer), 200)
                self.assertEqual(request('GET', '/api/metrics/history', viewer), 200)
                self.assertEqual(request('GET', '/api/traffic', viewer), 403)
                self.assertEqual(request('GET', '/api/users', viewer), 403)
                self.assertEqual(request('POST', '/api/egress/apply', viewer, {'profile': 'ai', 'mode': 'ipsec'}), 403)
                self.assertEqual(request('POST', '/api/egress/apply', operator, {'profile': 'cn', 'mode': 'ipsec'}), 403)
                self.assertEqual(request('POST', '/api/egress/apply', operator, {'profile': 'ai', 'mode': 'ipsec'}), 202)
                self.assertEqual(submitted[0][2]['actor'], 'operate')
                self.assertEqual(request('GET', '/api/users', admin), 200)
                self.assertEqual(request('POST', '/logout', viewer, {}), 204)
                self.assertEqual(request('GET', '/api/ui/summary', viewer), 401)
            finally:
                server.shutdown()
                thread.join(2)
                server.server_close()


if __name__ == '__main__':
    unittest.main()
