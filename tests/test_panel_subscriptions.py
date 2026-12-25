"""Panel remote profiles must import without adopting their app-only settings."""
import copy
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'luci-app-nava/root/usr/lib/nava'))
import manager as m
from subscription import NavaError, build_config, parse_subscription_bundle


PROFILE = {
    'dns': {'servers': [{'type': 'local', 'tag': 'bootstrap'},
                       {'type': 'tcp', 'tag': 'remote', 'server': '198.18.0.1', 'server_port': 53, 'detour': 'proxy'}],
            'rules': [{'clash_mode': 'Direct', 'action': 'route', 'server': 'bootstrap'}],
            'final': 'remote', 'strategy': 'prefer_ipv4'},
    'inbounds': [{'type': 'tun', 'tag': 'tun-in', 'address': ['172.19.0.1/30'],
                  'platform': {'http_proxy': {'enabled': True, 'server_port': 2080}}}],
    'outbounds': [
        {'type': 'selector', 'tag': 'proxy', 'outbounds': ['Hysteria2']},
        {'type': 'hysteria2', 'tag': 'Hysteria2', 'server': '192.0.2.10', 'server_port': 443,
         'password': 'test-only', 'obfs': {'type': 'salamander', 'password': 'test-obfs'},
         'bbr_profile': 'standard', 'disable_chrome_parrot': False,
         'tls': {'enabled': True, 'server_name': 'example.test', 'insecure': True}},
        {'type': 'direct', 'tag': 'direct'}],
    'route': {'final': 'proxy', 'default_domain_resolver': {'server': 'bootstrap', 'strategy': 'prefer_ipv4'}},
    'experimental': {'clash_api': {'default_mode': 'Rule'}, 'cache_file': {'enabled': True}},
}


class PanelSubscriptionTests(unittest.TestCase):
    def test_full_panel_profile_preserves_protocol_options_and_router_ownership(self):
        nodes, warnings, dns, context = parse_subscription_bundle(json.dumps(PROFILE), include_context=True)
        self.assertEqual(warnings, [])
        self.assertEqual(len(nodes), 1)
        expected = copy.deepcopy(PROFILE['outbounds'][1])
        expected['tag'] = nodes[0]['id']
        self.assertEqual(nodes[0]['outbound'], expected)
        config = build_config(nodes, subscription_dns=dns, subscription_context=context)
        self.assertEqual(config['dns'], PROFILE['dns'])
        self.assertEqual(config['route']['default_domain_resolver'], PROFILE['route']['default_domain_resolver'])
        self.assertNotIn('experimental', config)
        self.assertNotIn('platform', config['inbounds'][0])
        self.assertIn(expected, config['outbounds'])

    def test_tuic_udp_over_stream_from_panel(self):
        profile = {'outbounds': [{'type': 'tuic', 'server': '192.0.2.10', 'server_port': 443,
                                 'uuid': '00000000-0000-4000-8000-000000000001', 'password': 'test',
                                 'udp_over_stream': True, 'tls': {'enabled': True, 'insecure': True}}]}
        nodes, warnings, _ = parse_subscription_bundle(json.dumps(profile))
        self.assertEqual(warnings, [])
        self.assertTrue(nodes[0]['outbound']['udp_over_stream'])

    def test_system_dns_translates_only_the_imported_tunnel_source(self):
        source = copy.deepcopy(PROFILE)
        source['inbounds'][0]['address'].append('fdfe:dcba:9876::1/126')
        tunnel_rule = {'source_ip_cidr': ['172.19.0.0/30', 'fdfe:dcba:9876::1/126'],
                       'action': 'route', 'server': 'remote'}
        lan_rule = {'source_ip_cidr': ['192.168.50.0/24'], 'action': 'route', 'server': 'bootstrap'}
        source['dns']['rules'].extend((lan_rule, tunnel_rule))
        source['dns']['final'] = 'bootstrap'
        nodes, _, dns, context = parse_subscription_bundle(json.dumps(source), include_context=True)
        config = build_config(nodes, dns_mode='system', subscription_dns=dns, subscription_context=context)
        self.assertEqual(config['dns']['rules'][:2], source['dns']['rules'][:2])
        self.assertEqual(config['dns']['rules'][2], {'inbound': ['tun-in', 'nava-dns-in'],
                                                     'action': 'route', 'server': 'remote'})
        self.assertEqual(config['dns']['final'], 'bootstrap')
        self.assertEqual(dns, source['dns'])
        old_context = {key: value for key, value in context.items() if key != 'tun_networks'}
        self.assertTrue(m.cached_subscription_dns_needs_update({'dns_mode': 'system'},
                                                              {'dns': dns, 'dns_context': old_context}))
        self.assertFalse(m.cached_subscription_dns_needs_update({'dns_mode': 'system'},
                                                               {'dns': dns, 'dns_context': context}))
        self.assertFalse(m.cached_subscription_dns_needs_update({'dns_mode': 'opendns'},
                                                               {'dns': dns, 'dns_context': old_context}))

    @unittest.skipUnless(os.environ.get('SING_BOX_TEST_BINARY'), 'Official core not provided')
    def test_panel_options_pass_real_core_validation(self):
        nodes, _, dns, context = parse_subscription_bundle(json.dumps(PROFILE), include_context=True)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'config.json'
            config = build_config(nodes, subscription_dns=dns, subscription_context=context)
            # Validate exported protocol options on macOS too. The complete
            # Linux TUN configuration is checked separately on the router.
            config['inbounds'] = [config['inbounds'][1]]
            path.write_text(json.dumps(config))
            result = subprocess.run([os.environ['SING_BOX_TEST_BINARY'], 'check', '-c', str(path)],
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(os.environ.get('SING_BOX_TEST_BINARY'), 'Official core not provided')
    def test_system_dns_routes_loopback_queries_by_the_imported_tunnel_rule(self):
        core = os.environ['SING_BOX_TEST_BINARY']
        address = '127.0.0.1'
        domain = 'nara-dns.example'
        expected = '192.0.2.42'
        with socket.socket() as proxy_port, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_port:
            proxy_port.bind((address, 0))
            dns_port.bind((address, 0))
            proxy_port_number = proxy_port.getsockname()[1]
            dns_port_number = dns_port.getsockname()[1]
        protocol = {'type': 'shadowsocks', 'method': 'aes-128-gcm', 'password': 'dns-test-fixture'}
        panel = {
            'dns': {'servers': [{'type': 'hosts', 'tag': 'admin-dns', 'predefined': {domain: expected}}]},
            'inbounds': [{**protocol, 'tag': 'managed', 'listen': address, 'listen_port': proxy_port_number}],
            'route': {'rules': [
                {'inbound': ['managed'], 'ip_cidr': ['198.18.0.1/32'], 'port': 53, 'action': 'hijack-dns'},
                {'action': 'reject'}]},
        }
        source = copy.deepcopy(PROFILE)
        source['dns']['servers'].append({'type': 'hosts', 'tag': 'fallback',
                                         'predefined': {domain: '192.0.2.99'}})
        source['dns']['final'] = 'fallback'
        source['dns']['rules'].append({'source_ip_cidr': '172.19.0.0/30',
                                      'action': 'route', 'server': 'remote'})
        source['outbounds'] = [{**protocol, 'tag': 'panel-node', 'server': address, 'server_port': proxy_port_number}]
        nodes, _, dns, context = parse_subscription_bundle(json.dumps(source), include_context=True)
        nara = build_config(nodes, selected=nodes[0]['id'], subscription_dns=dns, subscription_context=context)
        listener = next(inbound for inbound in nara['inbounds'] if inbound['tag'] == 'nava-dns-in')
        nara['inbounds'] = [{**listener, 'listen_port': dns_port_number}]
        nara['route']['auto_detect_interface'] = False
        query = struct.pack('!6H', 123, 0x0100, 1, 0, 0, 0) + b'\x08nara-dns\x07example\x00\x00\x01\x00\x01'
        with tempfile.TemporaryDirectory() as directory:
            processes = []
            reply = None
            try:
                for name, config in [('panel', panel), ('nara', nara)]:
                    path = Path(directory) / (name + '.json')
                    path.write_text(json.dumps(config))
                    processes.append(subprocess.Popen([core, 'run', '-c', str(path)], stderr=subprocess.PIPE))
                deadline = time.monotonic() + 5
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as request:
                    request.settimeout(.2)
                    while time.monotonic() < deadline and all(process.poll() is None for process in processes):
                        request.sendto(query, (address, dns_port_number))
                        try:
                            reply = request.recv(4096)
                            if len(reply) >= 12 and int.from_bytes(reply[6:8], 'big') > 0:
                                break
                        except socket.timeout:
                            continue
            finally:
                logs = []
                for process in reversed(processes):
                    if process.poll() is None:
                        process.kill()
                    logs.append(process.communicate(timeout=5)[1].decode())
        self.assertIsNotNone(reply, '\n'.join(logs))
        transaction_id, flags, questions, answers = struct.unpack('!4H', reply[:8])
        self.assertEqual((transaction_id, questions, answers), (123, 1, 1), '\n'.join(logs))
        self.assertEqual(flags & 0x800F, 0x8000)  # Response with NOERROR; AA depends on resolver type.
        self.assertTrue(reply.endswith(socket.inet_aton(expected)), '\n'.join(logs))

    @unittest.skipUnless(shutil.which('curl'), 'curl not provided')
    def test_both_link_formats_download_and_save_without_changing_active_connection(self):
        body = json.dumps(PROFILE).encode()
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        server = HTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as temp, patch.object(m, 'DATA', Path(temp) / 'data'), \
                    patch.object(m, 'RUN', Path(temp) / 'run'), patch.object(m, 'service') as service:
                m.DATA.mkdir(); m.RUN.mkdir()
                existing = m.validate_settings({'action': 'connect', 'subscription_url': 'https://existing.test/sub'})
                m.atomic_json(m.DATA / 'settings.json', existing)
                for label in ['json', 'app']:
                    url = 'http://127.0.0.1:%d/%s' % (server.server_port, label)
                    entered = url if label == 'json' else 'sing-box://import-remote-profile?url=' + quote(url, safe='') + '#Account'
                    prepared = m.validate_settings({'action': 'add_subscription', 'subscription_url': entered})
                    sid = prepared['operation_subscription']
                    m.execute('add_subscription', prepared)
                    saved = m.settings()
                    self.assertEqual(saved['active_subscription'], existing['active_subscription'])
                    self.assertEqual(saved['subscription_url'], existing['subscription_url'])
                    self.assertEqual(m.read_json(m.DATA / 'subscription.json')['entries'][sid]['nodes'][0]['name'], 'Hysteria2')
                service.assert_not_called()
                self.assertEqual(len(m.settings()['subscriptions']), 3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_new_hysteria_fields_do_not_allow_external_dependencies(self):
        for extra in [{'detour': 'other'}, {'plugin': '/bin/sh'},
                      {'tls': {'certificate_path': '/etc/shadow'}}]:
            profile = copy.deepcopy(PROFILE)
            profile['outbounds'][1].update(extra)
            with self.subTest(extra=extra), self.assertRaises(NavaError):
                parse_subscription_bundle(json.dumps(profile))

    def test_app_link_and_json_url_have_same_identity_and_duplicate_detection(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(m, 'DATA', Path(temp)):
            url = 'http://example.test:10001/AbCdEfGh/private-token?format=json&v=1'
            wrapper = 'sing-box://import-remote-profile?url=' + quote(url, safe='') + '#Account%20name'
            first = m.validate_settings({'action': 'add_subscription', 'subscription_url': wrapper})
            self.assertEqual(first['subscriptions'][0]['url'], url)
            self.assertEqual(first['operation_subscription'], m._subscription_id(url))
            self.assertEqual(first['active_subscription'], '')
            m.atomic_json(m.DATA / 'settings.json', first)
            with self.assertRaisesRegex(NavaError, 'already saved'):
                m.validate_settings({'action': 'add_subscription', 'subscription_url': url})
            edited = m.validate_settings({'action': 'edit_subscription', 'subscription_url': wrapper,
                                         'subscription_id': first['operation_subscription']})
            self.assertEqual(edited['subscriptions'][0]['url'], url)

    def test_import_link_cannot_bypass_http_url_restrictions(self):
        invalid = [
            'sing-box://other?url=https%3A%2F%2Fexample.test',
            'sing-box://import-remote-profile',
            'sing-box://import-remote-profile?url=',
            'sing-box://import-remote-profile?url=https://example.test&url=https://other.test',
            'sing-box://import-remote-profile?url=https://example.test&extra=true',
        ]
        for target in ['file:///etc/shadow', 'data:text/plain,hello', 'https://user:pass@example.test',
                       'https://example.test/#fragment', 'https://example.test:99999',
                       'https://example.test/\noutput=/etc/shadow',
                       'sing-box://import-remote-profile?url=https://example.test']:
            invalid.append('sing-box://import-remote-profile?url=' + quote(target, safe=''))
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(NavaError):
                m.subscription_url(value)


if __name__ == '__main__':
    unittest.main()
