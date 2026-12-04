#!/usr/bin/env python3
"""Gateway collector keeps raw health, evidence and credentials local."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


MODULE = Path(__file__).resolve().parents[1] / 'tools' / 'gateway_report.py'


class Reports(unittest.TestCase):
    def module(self):
        spec = importlib.util.spec_from_file_location('gateway_report_fixture', MODULE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_fresh_reports_use_local_evidence_and_project_only_approved_fields(self):
        report = self.module()
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            metrics = root / 'metrics.json'
            metrics.write_text(json.dumps({'health': {'status': 'healthy', 'sampled_at': 990,
                'checks': [{'name': 'fixture', 'status': 'ok'}], 'secret': 'fixture Password'}}))
            evidence = root / 'result.json'
            evidence.write_text(json.dumps({'status': 'PASS', 'completed_at': 995, 'credentials': 'secret'}))
            data = report.report(metrics, evidence, 'site01', 'gateway01', 'single', 'v1', now=1000)
            self.assertEqual(data['health'], 'healthy')
            self.assertEqual(data['role'], 'standalone')
            self.assertEqual(data['evidence_at'], 995)
            self.assertNotIn('secret', json.dumps(data).lower())
            stale = report.report(metrics, evidence, 'site01', 'gateway01', 'single', 'v1', now=1301)
            self.assertEqual(stale['health'], 'unknown')
            self.assertIsNone(stale['evidence_at'])

    def test_controller_requires_https_and_cannot_embed_a_password(self):
        report = self.module()
        self.assertEqual(report.endpoint('https://ops.example:8443/'), 'https://ops.example:8443/api/gateways/report')
        for url in ['http://ops.example/', 'https://admin:password@ops.example/', 'https://ops.example/?token=secret']:
            with self.subTest(url=url), self.assertRaises(ValueError):
                report.endpoint(url)


if __name__ == '__main__':
    unittest.main()
