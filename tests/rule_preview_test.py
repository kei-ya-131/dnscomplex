#!/usr/bin/env python3
"""Inspect rule preview through the installer-emitted management module."""
from pathlib import Path
import tempfile
import unittest

from web_operation_contract_test import web_module


class RulePreview(unittest.TestCase):
    def test_preview_normalizes_groups_and_detects_existing_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            web = web_module(root)
            web.RULE_DIR = root / 'rules'
            web.RULE_DIR.mkdir()
            (web.RULE_DIR / 'ai.custom').write_text('already.example\n')
            (web.RULE_DIR / 'cn-video.custom').write_text('conflict.example\n')
            web.CONFIG = str(root / 'config.env')
            Path(web.CONFIG).write_text('AI_GEOSITE_SOURCES=openai\nCN_VIDEO_SOURCES=bilibili\n')
            data = web.preview_rules({'profile': 'ai', 'action': 'add', 'kind': 'mixed',
                                      'value': 'New.Example.\nnew.example\nalready.example\nconflict.example\nbad domain'})
            self.assertFalse(data['ok'])
            self.assertEqual(data['values'], ['new.example', 'already.example', 'conflict.example'])
            self.assertEqual([row['state'] for row in data['rows']], ['add', 'duplicate', 'unchanged', 'overlap', 'invalid'])
            self.assertEqual((web.RULE_DIR / 'ai.custom').read_text(), 'already.example\n')
            self.assertEqual(data['revision'], web.config_revision())

    def test_source_choice_does_not_accept_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            web = web_module(root)
            web.RULE_DIR = root
            web.CONFIG = str(root / 'config.env')
            Path(web.CONFIG).write_text('AI_GEOSITE_SOURCES=openai\n')
            result = web.preview_rules({'profile': 'ai', 'action': 'remove', 'kind': 'source',
                                        'value': 'OpenAI\nexample.org'})
            self.assertEqual([row['state'] for row in result['rows']], ['remove', 'invalid'])
            self.assertFalse(result['ok'])


if __name__ == '__main__':
    unittest.main()
