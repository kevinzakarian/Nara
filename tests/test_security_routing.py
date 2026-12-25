"""Persisted routing inputs must remain valid across saves and corruption."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'luci-app-nava/root/usr/lib/nava'))
import routing
from subscription import NavaError


class RoutingSecurityTests(unittest.TestCase):
    def test_normalization_cannot_save_a_box_that_fails_next_apply(self):
        text = '\n'.join('é%d.é.é.é.example' % index for index in range(200))
        self.assertLess(len(text.encode()), routing.MAX_CUSTOM_BYTES)
        with self.assertRaisesRegex(NavaError, 'after normalization'):
            routing.validate_custom({'direct_domains': text})
        for field, value in [('vpn_domains', text[:2500]), ('direct_ips', '2001:db8:0:0::1\n198.51.100.1/24')]:
            saved = routing.validate_custom({field: value})
            self.assertEqual(routing.validate_custom(saved), saved)
        with self.assertRaisesRegex(NavaError, 'Unicode'):
            routing.validate_custom({'vpn_domains': '\ud800'})

    def test_bad_list_metadata_does_not_break_status_or_hash_arbitrary_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for value in (None, [], {'files': []}, {'files': {'ir-ip': 'invalid'}},
                          {'files': {'ir-ip': {'path': 42, 'bytes': 10}}}):
                with self.subTest(value=value):
                    summary = routing.summary(value, root)
                    self.assertFalse(any(summary['available'].values()))
            for item in ({'path': '/private/fixture', 'bytes': 16 * 1024 * 1024 + 1},
                         {'path': '/private/fixture', 'bytes': True},
                         {'path': '\0invalid', 'bytes': 1}):
                with self.subTest(item=item), self.assertRaises(NavaError):
                    routing.owned_path(root, 'ir-ip', item)

    def test_unreadable_or_malformed_runtime_never_prunes_active_generations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); base = root / 'routing-lists'
            old = base / 'generation-old'; old.mkdir(parents=True)
            current = base / 'generation-current'; current.mkdir()
            manifest = {'files': {'ir-ip': {'path': str(current / 'ir-ip.srs')}}}
            for raw in ('{broken', 'null', json.dumps({'route': []}), json.dumps({'route': {'rule_set': [None]}})):
                with self.subTest(raw=raw):
                    (root / 'config.json').write_text(raw)
                    routing.prune(root, manifest)
                    self.assertTrue(old.is_dir())
                    self.assertTrue(current.is_dir())


if __name__ == '__main__':
    unittest.main()
