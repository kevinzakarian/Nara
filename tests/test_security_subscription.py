"""Subscription trust boundaries and malformed-input regressions."""
import base64
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'luci-app-nava/root/usr/lib/nava'))
from subscription import NavaError, build_config, parse_subscription_bundle


class SubscriptionSecurityTests(unittest.TestCase):
    def node(self):
        return {'type': 'trojan', 'server': '203.0.113.8', 'server_port': 443,
                'password': 'fixture-only', 'tls': {'enabled': True}}

    def parse(self, node=None, **extra):
        return parse_subscription_bundle(json.dumps({'outbounds': [node or self.node()], **extra}), include_context=True)

    def test_case_insensitive_core_field_matching_cannot_read_local_files(self):
        # Go accepts these spellings as certificate_path/client_key_path.
        # The subscription must fail before it is ever handed to the core.
        for key in ('certificate_path', 'Certificate_Path', 'CERTIFICATE_PATH',
                    'client_Key_Path', 'Client_Certificate_Path', 'Certificate_Provider'):
            with self.subTest(key=key):
                node = self.node(); node['tls'][key] = '/private/fixture-only.pem'
                with self.assertRaisesRegex(NavaError, 'External files'):
                    self.parse(node)
        for options in ({'ech': {'Config_Path': '/private/fixture'}},
                        {'ECH': {'CONFIG_PATH': '/private/fixture'}},
                        {'ACME': {'Data_Directory': '/private/fixture'}}):
            with self.subTest(options=options):
                node = self.node(); node['tls'].update(options)
                with self.assertRaisesRegex(NavaError, 'External files'):
                    self.parse(node)

    def test_inline_tls_and_http_transport_headers_still_work(self):
        node = self.node()
        node['tls'].update(certificate=['inline-fixture'], client_certificate=['client-fixture'],
                           client_key=['key-fixture'])
        node['transport'] = {'type': 'ws', 'path': '/websocket', 'headers': {'Host': 'cdn.example'}}
        original = copy.deepcopy(node)
        nodes, _, _, _ = self.parse(node)
        generated = build_config(nodes)
        self.assertEqual(node, original)
        self.assertEqual(generated['outbounds'][-1]['transport'], node['transport'])
        self.assertEqual(generated['outbounds'][-1]['tls'], node['tls'])

    def test_nonfinite_numbers_deep_json_and_invalid_unicode_fail_cleanly(self):
        for raw in ('{"outbounds":' + '[' * 1100 + '0' + ']' * 1100 + '}',
                    json.dumps({'outbounds': [self.node()], 'unused': float('inf')}),
                    json.dumps({'outbounds': [self.node()], 'unused': float('nan')}),
                    '{"outbounds": [], "unused": 1e9999}',
                    json.dumps({'outbounds': [self.node()], 'unused': '\ud800'})):
            with self.subTest(sample=raw[:40]), self.assertRaises(NavaError):
                parse_subscription_bundle(raw, include_context=True)
        with self.assertRaisesRegex(NavaError, 'UTF-8'):
            parse_subscription_bundle('\ud800')

    def test_json_value_budget_precedes_large_array_decode(self):
        raw = '{"outbounds":[],"unused":[' + ','.join('0' for _ in range(100001)) + ']}'
        with self.assertRaisesRegex(NavaError, 'too many values'):
            parse_subscription_bundle(raw)
        node = self.node(); node['password'] = 'quoted [,[]]' * 40
        self.assertEqual(len(self.parse(node)[0]), 1)

    def test_zero_and_fractional_ports_do_not_connect_to_another_port(self):
        for scheme in ('trojan', 'hy2', 'anytls'):
            with self.subTest(scheme=scheme), self.assertRaises(NavaError):
                parse_subscription_bundle(scheme + '://fixture@203.0.113.8:0')
        for invalid in (0, 443.5, 443.0, True):
            with self.subTest(port=invalid), self.assertRaises(NavaError):
                node = self.node(); node['server_port'] = invalid
                self.parse(node)

    def test_malformed_dns_metadata_cannot_crash_an_otherwise_valid_update(self):
        # Empty DNS has no dependencies to apply.
        nodes, _, dns, context = self.parse(dns={'servers': []}, http_clients=42)
        self.assertIn('error', context)
        self.assertNotIn('dns', build_config(nodes, subscription_dns=dns, subscription_context=context))
        for dns in ({'servers': [None]}, {'servers': [{'type': [], 'path': '/private/fixture'}]},
                    {'servers': [{'type': 'hosts', 'Path': '/private/fixture'}]},
                    {'servers': [{'type': 'https', 'Type': 'hosts', 'path': '/private/fixture'}]},
                    {'servers': [{'type': 'https', 'tls': {'Certificate_Path': '/private/fixture'}}]},
                    {'servers': [{'type': 'https', 'tls': {'path': '/private/fixture'}}]}):
            with self.subTest(dns=dns), self.assertRaises(NavaError):
                self.parse(dns=dns)

    def test_dns_rejects_router_network_namespace_even_when_cached(self):
        dns = {'servers': [{'type': 'tcp', 'tag': 'remote', 'server': '192.0.2.1', 'NetNS': 'fixture'}]}
        with self.assertRaisesRegex(NavaError, 'external files or services'):
            self.parse(dns=dns)
        nodes, _, _, _ = self.parse()
        with self.assertRaisesRegex(NavaError, 'external files or services'):
            build_config(nodes, dns_mode='system', subscription_dns=dns)
        self.assertEqual(build_config(nodes, dns_mode='opendns', subscription_dns=dns)['dns']['final'], 'remote-dns')

    def test_dns_dependency_chain_is_bounded(self):
        nodes = [self.node()]
        nodes[0]['tag'] = 'leaf'
        for index in range(100):
            nodes.append({'type': 'selector', 'tag': 'group-%d' % index,
                          'outbounds': ['group-%d' % (index + 1) if index < 99 else 'leaf']})
        parsed, _, dns, context = parse_subscription_bundle(json.dumps({
            'outbounds': nodes, 'dns': {'servers': [{'type': 'udp', 'server': '9.9.9.9', 'detour': 'group-0'}]}
        }), include_context=True)
        self.assertIn('error', context)
        with self.assertRaisesRegex(NavaError, 'unresolved outbound dependency'):
            build_config(parsed, subscription_dns=dns, subscription_context=context)
        override = build_config(parsed, dns_mode='google', subscription_dns=dns, subscription_context=context)
        self.assertNotIn('group-0', {outbound['tag'] for outbound in override['outbounds']})

    def test_vmess_json_uses_same_number_and_nesting_boundaries(self):
        for value in ('{"aid": Infinity}', '[' * 40 + '0' + ']' * 40):
            link = 'vmess://' + base64.b64encode(value.encode()).decode()
            with self.subTest(value=value[:30]), self.assertRaises(NavaError):
                parse_subscription_bundle(link)

    def test_query_parameter_budget_also_applies_to_shadowsocks(self):
        query = '&'.join('field%d=value' % index for index in range(129))
        for link in ('trojan://fixture@203.0.113.8:443?', 'ss://YWVzLTEyOC1nY206Zml4dHVyZQ@203.0.113.8:8388?'):
            with self.subTest(link=link), self.assertRaisesRegex(NavaError, 'too many query parameters'):
                parse_subscription_bundle(link + query)


if __name__ == '__main__':
    unittest.main()
