import os
from pathlib import Path
import socket
from socketserver import StreamRequestHandler, TCPServer
import struct
import subprocess
import sys
import time
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'luci-app-nava/root/usr/lib/nava'))
import resolver
import diagnostics
import manager
from subscription import parse_subscription


class ResolverAuditTests(unittest.TestCase):
    def test_numeric_address_does_not_start_a_dns_child(self):
        with patch.object(resolver.subprocess, 'run') as run:
            rows = resolver.getaddrinfo('192.0.2.7', 443)
        self.assertEqual(rows[0][4], ('192.0.2.7', 443))
        run.assert_not_called()

    def test_local_hostname_preserves_socket_record_shape(self):
        rows = resolver.getaddrinfo('localhost', 53, family=socket.AF_INET, type=socket.SOCK_DGRAM)
        self.assertTrue(rows)
        self.assertEqual(rows[0][0:2], (socket.AF_INET, socket.SOCK_DGRAM))
        self.assertIsInstance(rows[0][4], tuple)
        self.assertEqual(rows[0][4][1], 53)

    def test_stalled_resolver_is_killed_and_reaped_without_leaking_hostname(self):
        child_pids = []
        run = subprocess.run

        def capture(*args, **kwargs):
            try:
                return run(*args, **kwargs)
            except subprocess.TimeoutExpired as error:
                child_pids.append(int(error.stdout.strip()))
                raise

        start = time.monotonic()
        with patch.object(resolver, '_LOOKUP', 'import os, time; print(os.getpid(), flush=True); time.sleep(60)'), \
                patch.object(resolver.subprocess, 'run', side_effect=capture):
            with self.assertRaisesRegex(OSError, '^System DNS lookup timed out.$'):
                resolver.getaddrinfo('private-server.example', 443, timeout=0.4)
        self.assertLess(time.monotonic() - start, 3)
        self.assertEqual(len(child_pids), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(child_pids[0], 0)

    def test_diagnostic_endpoint_honors_ipv6_disabled_and_prefers_ipv4(self):
        v4 = (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.0.2.9', 443))
        v6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('2001:db8::9', 443, 0, 0))
        with patch.object(diagnostics, 'getaddrinfo', return_value=[v6, v4]) as lookup:
            self.assertEqual(diagnostics.endpoint('server.example', 443), v4)
            diagnostics.endpoint('server.example', 443, ipv6=False)
        self.assertEqual(lookup.call_args.kwargs['family'], socket.AF_INET)

    def test_bootstrap_uses_only_numeric_public_profile_upstreams_and_prefers_explicit_tag(self):
        profile = {'servers': [
            {'type': 'tcp', 'tag': 'panel-bridge', 'server': '198.18.0.1', 'detour': 'proxy'},
            {'type': 'local', 'tag': 'router'},
            {'type': 'udp', 'tag': 'alternate', 'server': '9.9.9.9'},
            {'type': 'tcp', 'tag': 'preferred', 'server': '8.8.8.8', 'detour': 'proxy', 'domain_resolver': 'router'},
            {'type': 'https', 'tag': 'encrypted', 'server': '1.1.1.1'},
            {'type': 'tcp', 'tag': 'private', 'server': '192.168.1.1'},
            {'type': 'tcp', 'tag': 'another-proxy', 'server': '8.8.4.4', 'detour': 'another-group'},
        ]}
        self.assertEqual(resolver.bootstrap_servers(profile, {'server': 'preferred'}),
                         [('8.8.8.8', 53, 'tcp'), ('9.9.9.9', 53, 'udp')])

    def test_bootstrap_does_not_send_private_names_to_profile_upstreams(self):
        with patch.object(resolver, '_exchange') as exchange:
            for name in ('printer', 'printer.lan', 'printer.local.', 'printer.home.arpa'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    resolver.bootstrap_lookup(name, [('8.8.8.8', 53, 'tcp')], ipv6=False)
        exchange.assert_not_called()

    def test_bootstrap_tcp_resolves_compressed_alias_and_ignores_unrelated_answers(self):
        class DNS(StreamRequestHandler):
            def handle(self):
                length = struct.unpack('!H', self.rfile.read(2))[0]
                query = self.rfile.read(length)
                response = query[:2] + struct.pack('!5H', 0x8180, 1, 3, 0, 0) + query[12:]
                address_header = struct.pack('!HHIH', 1, 1, 60, 4)
                response += b'\x05other\xc0\x10' + address_header + socket.inet_aton('1.1.1.1')
                alias = b'\x03new\xc0\x10'
                response += b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 60, len(alias)) + alias
                response += alias + address_header + socket.inet_aton('93.184.216.34')
                self.wfile.write(struct.pack('!H', len(response)) + response)

        with TCPServer(('127.0.0.1', 0), DNS) as server:
            thread = threading.Thread(target=server.handle_request, daemon=True)
            thread.start()
            address, port = server.server_address
            result = resolver.bootstrap_lookup('old.fixture.net', [(address, port, 'tcp')], ipv6=False)
            thread.join(2)
        self.assertEqual(result, '93.184.216.34')

    def test_url_test_does_not_load_broken_sibling_nodes(self):
        nodes, _ = parse_subscription('trojan://secret@192.0.2.1:443')
        broken = {'id': 'node-0000000000000000', 'name': 'Invalid sibling', 'outbound': {'type': 'unknown'}}
        candidate = diagnostics.isolated_config({'nodes': [nodes[0], broken]}, nodes[0]['id'], manager.DEFAULTS, 12345, 'eth0')
        self.assertNotIn(broken['id'], [item.get('tag') for item in candidate['outbounds']])
        self.assertEqual(candidate['outbounds'][0]['outbounds'], [nodes[0]['id']])


if __name__ == '__main__':
    unittest.main()
