import copy
import json
import os
from pathlib import Path
import socket
from socketserver import StreamRequestHandler, TCPServer
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'luci-app-nava/root/usr/lib/nava'))
import dns_forwarding as dns
import manager as m
from subscription import NavaError, build_config, parse_subscription


class ForwardingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.run = self.base / 'run'
        self.configs = self.base / 'etc'
        self.configs.mkdir()
        self.patches = [patch.object(dns, 'RUN', self.run), patch.object(dns, 'CONFIG_DIR', self.configs)]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.temp.cleanup()

    def instance(self, name):
        directory = self.base / ('dnsmasq.' + name + '.d')
        directory.mkdir()
        (self.configs / ('dnsmasq.conf.' + name)).write_text('conf-dir=' + str(directory) + '\nserver=192.168.50.1\n')
        return directory

    def test_multiple_instances_forward_then_restore_without_editing_user_config(self):
        first, second = self.instance('abc'), self.instance('def')
        user = first / 'custom.conf'
        user.write_text('server=/internal.test/192.168.50.2\n')
        before = {path: path.read_bytes() for path in self.configs.glob('*')}
        with patch.object(dns, 'restart') as restart:
            dns.update(True)
            dns.update(True)  # Idempotent, no extra restart.
            self.assertEqual(restart.call_count, 1)
            for directory in (first, second):
                content = (directory / 'nava.conf').read_text()
                self.assertIn('server=/#/127.0.0.1#15353', content)
                self.assertIn('no-resolv', content)
            dns.update(False)
            self.assertEqual(restart.call_count, 2)
        self.assertFalse((first / 'nava.conf').exists())
        self.assertFalse((second / 'nava.conf').exists())
        self.assertEqual(user.read_text(), 'server=/internal.test/192.168.50.2\n')
        self.assertEqual(before, {path: path.read_bytes() for path in self.configs.glob('*')})

    def test_failed_restart_rolls_back_all_files(self):
        directory = self.instance('abc')
        with patch.object(dns, 'restart', side_effect=[NavaError('restart failed'), None]):
            with self.assertRaises(NavaError):
                dns.update(True)
        self.assertFalse((directory / 'nava.conf').exists())
        self.assertFalse((self.run / 'dns-files.json').exists())

    def test_collision_preserves_unowned_file(self):
        directory = self.instance('abc')
        (directory / 'nava.conf').write_text('server=8.8.8.8\n')
        with patch.object(dns, 'restart') as restart:
            with self.assertRaises(NavaError):
                dns.update(True)
        restart.assert_not_called()
        self.assertEqual((directory / 'nava.conf').read_text(), 'server=8.8.8.8\n')

    def test_stopped_watcher_cannot_remove_new_connection_forwarding(self):
        directory = self.instance('abc')
        old_generation = dns.arm()
        with patch.object(dns, 'restart') as restart:
            dns.update(True, old_generation)
            new_generation = dns.arm()
            dns.update(True, new_generation)
            self.assertFalse(dns.update(False, old_generation))
            self.assertTrue((directory / 'nava.conf').exists())
            self.assertFalse(dns.update(True, old_generation))
            self.assertEqual(restart.call_count, 1)
            dns.status('ready', generation=new_generation)
            dns.status('error', 'Old failure', old_generation)
            self.assertEqual(m.read_json(self.run / 'dns-status.json')['state'], 'ready')
            dns.update(False, new_generation)

    def test_stop_recovers_owned_file_without_a_saved_manifest(self):
        directory = self.instance('orphan')
        (directory / 'nava.conf').write_text(dns.CONTENT)
        with patch.object(dns, 'restart') as restart:
            dns.update(False)
        restart.assert_called_once()
        self.assertFalse((directory / 'nava.conf').exists())

    def test_stop_retry_never_restores_forwarding_to_a_dead_listener(self):
        directory = self.instance('abc')
        with patch.object(dns, 'restart'):
            dns.update(True)
        with patch.object(dns, 'restart', side_effect=[NavaError('restart failed'), None]):
            self.assertTrue(dns.update(False))
        self.assertFalse((directory / 'nava.conf').exists())

    def test_failed_stop_reload_does_not_resurrect_dead_listener(self):
        directory = self.instance('abc')
        with patch.object(dns, 'restart'):
            dns.update(True)
        with patch.object(dns, 'restart', side_effect=NavaError('restart failed')):
            with self.assertRaisesRegex(NavaError, 'could not reload'):
                dns.update(False)
        self.assertFalse((directory / 'nava.conf').exists())
        # The record remains available to retry, although the file is gone.
        self.assertEqual(m.read_json(self.run / 'dns-files.json'), [str(directory / 'nava.conf')])

    def test_missing_dnsmasq_cannot_silently_ignore_override(self):
        with self.assertRaises(NavaError):
            dns.update(True)
        with patch.object(dns, 'restart') as restart:
            dns.update(False)
        restart.assert_not_called()

    def test_local_dns_instance_uses_original_upstreams_and_ignores_nara_forwarding(self):
        directory = self.instance('router')
        (directory / 'nava.conf').write_text(dns.CONTENT)
        (directory / 'custom.conf').write_text('server=/internal.test/192.0.2.10\naddress=/internal.test/192.0.2.20\n')
        base = self.configs / 'dnsmasq.conf.router'
        original_resolv = self.base / 'system-resolv.conf'
        wan_resolv = self.base / 'wan-resolv.conf'
        base.write_text(base.read_text() + 'resolv-file=' + str(original_resolv) + '\n'
                        'dhcp-range=192.0.2.10,192.0.2.20,12h\n'
                        'enable-ubus=dnsmasq\nport=53\nlisten-address=0.0.0.0\n')
        with patch.object(dns, 'SYSTEM_RESOLV', original_resolv), patch.object(dns, 'WAN_RESOLV', wan_resolv):
            configuration = dns.local_dns_config().splitlines()
        self.assertIn('resolv-file=' + str(wan_resolv), configuration)
        self.assertIn('server=/internal.test/192.0.2.10', configuration)
        self.assertIn('address=/internal.test/192.0.2.20', configuration)
        self.assertIn('listen-address=127.0.0.1', configuration)
        self.assertTrue({'no-resolv', 'server=/#/127.0.0.1#15353', 'port=53'}.isdisjoint(configuration))
        self.assertFalse(any(line.startswith(('dhcp-', 'enable-ubus=')) for line in configuration))
        self.assertEqual((directory / 'nava.conf').read_text(), dns.CONTENT)

    def test_profiles_without_forwarding_do_not_need_a_separate_local_resolver(self):
        nodes, _ = parse_subscription('trojan://fixture@192.0.2.1:443')
        config = build_config(nodes, subscription_dns={'servers': [{'type': 'local', 'tag': 'local-dns'}]})
        path = self.base / 'config.json'
        path.write_text(json.dumps(config))
        with patch.object(dns, 'CONFIG', path), patch.object(dns.pwd, 'getpwnam') as user:
            self.assertEqual(dns.prepare_local_dns(), path)
        user.assert_not_called()

    @unittest.skipUnless(os.environ.get('SING_BOX_TEST_BINARY'), 'Official core not provided')
    def test_mixed_profile_routes_local_and_remote_dns_without_reforwarding_to_the_core(self):
        class LocalResolver(StreamRequestHandler):
            def handle(self):
                length = struct.unpack('!H', self.rfile.read(2))[0]
                query = self.rfile.read(length)
                reply = (query[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + query[12:]
                         + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('192.0.2.11'))
                self.wfile.write(struct.pack('!H', len(reply)) + reply)

        with TCPServer(('127.0.0.1', 0), LocalResolver) as local, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
            reserved.bind(('127.0.0.1', 0))
            listen_port = reserved.getsockname()[1]
            reserved.close()
            nodes, _ = parse_subscription('trojan://fixture@192.0.2.1:443')
            profile_dns = {
                'servers': [{'type': 'local', 'tag': 'local-dns'}, {
                    'type': 'hosts', 'tag': 'remote', 'predefined': {'remote.fixture.test': '192.0.2.12'}
                }],
                'rules': [{'domain': 'remote.fixture.test', 'action': 'route', 'server': 'remote'}],
                'final': 'local-dns',
            }
            config = build_config(nodes, selected=nodes[0]['id'], subscription_dns=profile_dns,
                                  subscription_context={'domain_resolver': 'local-dns'})
            with patch.object(dns, 'LOCAL_PORT', local.server_address[1]):
                runtime = dns.bridge_local_dns(copy.deepcopy(config), 453)
            self.assertEqual(runtime['inbounds'][0]['exclude_uid'], [453])
            self.assertEqual(runtime['dns']['rules'], profile_dns['rules'])
            self.assertEqual(runtime['dns']['final'], 'local-dns')
            self.assertEqual(config['dns'], profile_dns)
            self.assertEqual(runtime['dns']['servers'][1], profile_dns['servers'][1])
            inbound = next(item for item in runtime['inbounds'] if item['tag'] == 'nava-dns-in')
            runtime['inbounds'] = [{**inbound, 'listen_port': listen_port}]
            runtime['route']['auto_detect_interface'] = False
            path = self.base / 'runtime.json'
            path.write_text(json.dumps(runtime))
            process = subprocess.Popen([os.environ['SING_BOX_TEST_BINARY'], 'run', '-c', str(path)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            thread = threading.Thread(target=local.serve_forever, daemon=True)
            thread.start()
            replies = {}
            try:
                for label in ('local', 'remote'):
                    name = b''.join(bytes([len(part)]) + part.encode() for part in (label + '.fixture.test').split('.'))
                    query = struct.pack('!6H', 123, 0x0100, 1, 0, 0, 0) + name + b'\x00' + struct.pack('!HH', 1, 1)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as request:
                        request.settimeout(.2)
                        deadline = time.monotonic() + 5
                        while process.poll() is None and time.monotonic() < deadline:
                            request.sendto(query, ('127.0.0.1', listen_port))
                            try:
                                replies[label] = request.recv(4096)
                                break
                            except socket.timeout:
                                continue
            finally:
                if process.poll() is None:
                    process.kill()
                _, log = process.communicate(timeout=5)
                local.shutdown()
                thread.join(timeout=2)
            for label, expected in [('local', '192.0.2.11'), ('remote', '192.0.2.12')]:
                self.assertIn(label, replies, log.decode())
                self.assertEqual(struct.unpack('!H', replies[label][6:8])[0], 1, log.decode())
                self.assertTrue(replies[label].endswith(socket.inet_aton(expected)), log.decode())

    def test_default_never_injects_dns_listener_or_override(self):
        nodes, _ = parse_subscription('trojan://secret@example.com:443')
        default = build_config(nodes)
        self.assertNotIn('dns', default)
        self.assertFalse(any(item['tag'] == 'nava-dns-in' for item in default['inbounds']))
        for ip in ('9.9.9.9', '94.140.14.14'):
            custom = build_config(nodes, dns_mode='custom', custom_dns=ip)
            self.assertEqual(custom['dns']['servers'][0]['server'], ip)
            listener = next(item for item in custom['inbounds'] if item['tag'] == 'nava-dns-in')
            self.assertEqual(listener['listen'], '127.0.0.1')
            self.assertEqual(listener['listen_port'], 15353)
            self.assertEqual(custom['route']['rules'][0]['action'], 'hijack-dns')

    def test_hostname_bootstrap_is_pinned_before_forwarding(self):
        nodes, _ = parse_subscription('trojan://secret@example.com:443')
        custom = build_config(nodes, dns_mode='custom', custom_dns='https://dns.quad9.net/dns-query')
        with patch.object(m, 'getaddrinfo', return_value=[(2, 2, 17, '', ('9.9.9.9', 53))]):
            m.prepare_dns_bootstrap(custom)
        bootstrap = next(server for server in custom['dns']['servers'] if server['tag'] == 'bootstrap')
        self.assertEqual(bootstrap['server'], '9.9.9.9')
        self.assertEqual(bootstrap['tls']['server_name'], 'dns.quad9.net')
        self.assertNotIn('domain_resolver', bootstrap)

    def test_forwarding_failure_restores_old_connection(self):
        data = self.base / 'data'
        data.mkdir()
        nodes, _ = parse_subscription('trojan://secret@203.0.113.8:443')
        with patch.object(m, 'DATA', data), patch.object(m, 'RUN', self.run), \
                patch.object(m, 'check_config'), patch.object(m, 'wait_running'), \
                patch.object(m, 'running', return_value=True), \
                patch.object(m, 'wait_dns', side_effect=[NavaError('Failed DNS'), None]) as wait_dns, \
                patch.object(m, 'probe', return_value=True) as probe, patch.object(m, 'service') as service:
            m.atomic_json(data / 'config.json', {'old': True})
            with self.assertRaisesRegex(NavaError, 'Failed DNS.*restored and verified'):
                m.activate({**m.DEFAULTS, 'dns_mode': 'custom', 'custom_dns': '9.9.9.9'}, {'nodes': nodes})
            self.assertEqual(wait_dns.call_count, 2)
            probe.assert_called_once_with()
            self.assertEqual(m.read_json(data / 'config.json'), {'old': True})
            self.assertEqual([call.args[0] for call in service.call_args_list], ['stop', 'start', 'stop', 'start'])
            self.assertFalse((data / 'settings.json').exists())


if __name__ == '__main__':
    unittest.main()
