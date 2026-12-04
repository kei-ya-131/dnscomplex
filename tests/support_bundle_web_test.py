#!/usr/bin/env python3
"""Private, bounded support bundle handoff through the actual emitted module."""
import os
from pathlib import Path
import tempfile
import time
import unittest

from web_operation_contract_test import web_module


class BundleHandoff(unittest.TestCase):
    def test_created_file_is_private_retrievable_and_expires(self):
        with tempfile.TemporaryDirectory() as tmp:
            web = web_module(Path(tmp))
            web.BUNDLE_DIR = Path(tmp) / 'private-bundles'
            seen = []

            def produce(args, _):
                seen.append(args)
                Path(args[args.index('--output') + 1]).write_bytes(b'fixture archive')
                return {'ok': True, 'output': 'private path'}

            web.run = produce
            result = web.create_support_bundle('minimal')
            key = result['bundle_id']
            self.assertTrue(result['ok'])
            self.assertIn('minimal', seen[0])
            self.assertNotIn(tmp, str(result))
            with web.open_support_bundle(key) as stream:
                self.assertEqual(stream.read(), b'fixture archive')
                self.assertEqual(os.fstat(stream.fileno()).st_mode & 0o777, 0o600)
            old = time.time() - 86401
            os.utime(web.BUNDLE_DIR / (key + '.tar.gz'), (old, old))
            with self.assertRaises(FileNotFoundError):
                web.open_support_bundle(key)
            with self.assertRaises(FileNotFoundError):
                web.open_support_bundle('../not-a-bundle')


if __name__ == '__main__':
    unittest.main()
