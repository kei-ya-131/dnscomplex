#!/usr/bin/env python3
"""Contracts for local-only Prometheus and Alertmanager examples."""
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / 'examples' / 'prometheus'
PROMETHEUS = EXAMPLES / 'dnscomplex-prometheus.yml'
ALERTMANAGER = EXAMPLES / 'dnscomplex-alertmanager.yml'
RULES = EXAMPLES / 'dnscomplex-rules.yml'

class OpsAlertingConfig(unittest.TestCase):
    def test_all_three_configs_exist(self):
        for path in (PROMETHEUS, ALERTMANAGER, RULES):
            self.assertTrue(path.is_file(), f'missing {path.relative_to(ROOT)}')

    def test_prometheus_scrapes_and_notifies_only_loopback_services(self):
        text = PROMETHEUS.read_text()
        self.assertIn('127.0.0.1:9108', text)
        self.assertIn('127.0.0.1:9093', text)
        self.assertIn('dnscomplex-rules.yml', text)
        self.assertNotIn('0.0.0.0', text)
        self.assertNotIn('localhost:', text)

    def test_alertmanager_is_silent_by_default_and_supports_loopback_opt_in(self):
        text = ALERTMANAGER.read_text()
        self.assertIn('dnscomplex-local-test', text)
        self.assertIn("group_by: ['alertname', 'severity', 'profile']", text)
        self.assertIn('send_resolved: true', text)
        self.assertIn('http://127.0.0.1:', text)
        self.assertIn('私人設定', text)
        self.assertNotIn('https://', text)
        self.assertNotIn('dnscomplex-loopback-webhook', text.split('receivers:', 1)[0])
        default_receiver = text.split('  - name: dnscomplex-local-test\n', 1)[1].split('  - name: dnscomplex-local-test-critical', 1)[0]
        self.assertNotIn('webhook_configs:', default_receiver)

    def test_existing_and_new_alert_rules_are_included(self):
        text = RULES.read_text()
        for alert in (
            'DnscomplexConntrackHigh', 'DnscomplexConntrackCritical',
            'DnscomplexDnsLatencyHigh', 'DnscomplexDnsSuccessLow',
            'DnscomplexNftsetStale', 'DnscomplexHealthUnhealthy',
            'DnscomplexDefaultIpv6Broken', 'DnscomplexIpsecDown',
            'DnscomplexAdGuardCacheEnabled', 'DnscomplexExporterUnavailable',
            'DnscomplexGatewayNotReady', 'DnscomplexProfileHealthWarning',
            'DnscomplexProfileHealthFailed', 'DnscomplexProfileHealthUnknown',
            'DnscomplexProfileHealthStale', 'DnscomplexProfileHealthMissing',
        ):
            self.assertIn(f'alert: {alert}', text)

    def test_rules_use_metrics_without_domain_or_secret_payloads(self):
        text = RULES.read_text()
        for metric in (
            'dnscomplex_health_status', 'dnscomplex_dns_success_ratio',
            'dnscomplex_dns_latency_p95_ms', 'dnscomplex_conntrack_usage_ratio',
            'dnscomplex_ipsec_up', 'dnscomplex_gateway_ready',
            'dnscomplex_profile_health_status', 'dnscomplex_profile_health_age_seconds',
        ):
            self.assertIn(metric, text)
        self.assertNotIn('$labels.domain', text)
        self.assertNotIn('$labels.secret', text)
        self.assertNotIn('$labels.password', text)
        self.assertIn('dnscomplex_profile_health_status{profile=~\"ai|cn|default\"} == 1', text)
        self.assertIn('dnscomplex_profile_health_status{profile=~\"ai|cn|default\"} == 2', text)
        self.assertIn('dnscomplex_profile_health_status{profile=~\"ai|cn|default\"} == 3', text)
        self.assertIn('dnscomplex_gateway_ready == 0', text)

    def test_yaml_parser_accepts_all_configs_when_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML is not installed; YAML syntax parse skipped')
        for path in (PROMETHEUS, ALERTMANAGER, RULES):
            self.assertIsInstance(yaml.safe_load(path.read_text()), dict, str(path))

    def test_promtool_validates_when_installed(self):
        promtool = shutil.which('promtool')
        if not promtool:
            self.skipTest('promtool is not installed; Prometheus config/rules validation skipped')
        subprocess.run([promtool, 'check', 'config', str(PROMETHEUS)], check=True)
        subprocess.run([promtool, 'check', 'rules', str(RULES)], check=True)

    def test_amtool_validates_when_installed(self):
        amtool = shutil.which('amtool')
        if not amtool:
            self.skipTest('amtool is not installed; Alertmanager config validation skipped')
        subprocess.run([amtool, 'check-config', str(ALERTMANAGER)], check=True)

if __name__ == '__main__':
    unittest.main(verbosity=2)
