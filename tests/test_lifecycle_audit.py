"""Regression coverage for DNS/network cleanup retries and exact ownership."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'luci-app-nava/root/usr/lib/nava'))
import dns_forwarding as dns
import manager as m
import network_cleanup as net
from subscription import NavaError


class DNSReloadRetryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.run, self.configs, self.fragment = base / 'run', base / 'etc', base / 'conf.d/nava.conf'
        self.configs.mkdir()
        self.fragment.parent.mkdir()
        (self.configs / 'dnsmasq.conf.test').write_text('conf-dir=%s\n' % self.fragment.parent)
        for attribute, value in [('RUN', self.run), ('CONFIG_DIR', self.configs)]:
            handle = patch.object(dns, attribute, value)
            handle.start()
            self.addCleanup(handle.stop)

    def test_retry_after_both_stop_restarts_failed_reloads_even_when_fragment_is_gone(self):
        with patch.object(dns, 'restart'):
            dns.update(True)
        with patch.object(dns, 'restart', side_effect=NavaError('restart failed')):
            with self.assertRaises(NavaError):
                dns.update(False)
        self.assertFalse(self.fragment.exists())
        self.assertTrue(m.read_json(self.run / 'dns-reload-pending.json'))
        with patch.object(dns, 'restart') as restart:
            dns.update(False)
        restart.assert_called_once()
        self.assertFalse(m.read_json(self.run / 'dns-reload-pending.json'))
        self.assertEqual(m.read_json(self.run / 'dns-files.json'), [])

    def test_crash_after_file_removal_before_reload_retains_recovery_intent(self):
        with patch.object(dns, 'restart'):
            dns.update(True)
        with patch.object(dns, 'restart', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                dns.update(False)
        self.assertFalse(self.fragment.exists())
        with patch.object(dns, 'restart') as restart:
            dns.update(False)
        restart.assert_called_once()

    def test_pending_reload_survives_failed_enable_and_failed_rollback_reload(self):
        with patch.object(dns, 'restart', side_effect=NavaError('restart failed')):
            with self.assertRaises(NavaError):
                dns.update(True)
        self.assertFalse(self.fragment.exists())
        with patch.object(dns, 'restart') as restart:
            dns.update(False)
        restart.assert_called_once()

    def test_atomic_fragment_failure_does_not_leave_partial_configuration(self):
        self.fragment.write_text(dns.CONTENT)
        with patch.object(dns.os, 'replace', side_effect=OSError('storage failure')):
            with self.assertRaises(OSError):
                dns.write_forwarding(self.fragment, dns.MARKER + 'server=/#/127.0.0.1#19999\n')
        self.assertEqual(self.fragment.read_text(), dns.CONTENT)
        self.assertEqual(list(self.fragment.parent.iterdir()), [self.fragment])

    def test_stale_watcher_cannot_clear_new_generations_reload_intent(self):
        old = dns.arm()
        dns.arm()
        m.atomic_json(self.run / 'dns-reload-pending.json', True)
        with patch.object(dns, 'restart') as restart:
            self.assertFalse(dns.update(False, old))
        restart.assert_not_called()
        self.assertTrue(m.read_json(self.run / 'dns-reload-pending.json'))


class CleanupOwnershipTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        for attribute, value in [('RUN', base / 'run'), ('CONFIG', base / 'config.json'),
                                 ('PROC', base / 'proc'), ('FW4_INCLUDE', base / 'include.nft')]:
            handle = patch.object(net, attribute, value)
            handle.start()
            self.addCleanup(handle.stop)
        net.PROC.mkdir()
        self.options = {'table': 20220, 'priority': 20220, 'fallback': 42020, 'marks': ['0x6e01', '0x6e02', '0x6e03']}
        self.document = {'nftables': [{'table': {'family': 'inet', 'name': 'sing-box'}},
            {'rule': {'family': 'inet', 'table': 'sing-box', 'chain': 'prerouting', 'expr': [{'match': {'right': 'nava0'}}]}}]}
        # Real iproute2 emits JSON null for the "not" and "nop" flags.
        self.rules = [
            {'priority': 20220, 'src': 'all', 'fwmark': '0x6e02', 'goto': 20222},
            {'priority': 20221, 'src': 'all', 'fwmark': '0x6e01', 'table': '20220'},
            {'priority': 20222, 'src': 'all', 'nop': None},
            {'priority': 42020, 'src': 'all', 'not': None, 'fwmark': '0x6e02', 'table': '20220'}]
        self.calls = []
        def execute(args):
            self.calls.append(args)
            if args == ['nft', '-j', 'list', 'ruleset']:
                result = self.document
            elif args == ['ip', '-j', 'link', 'show']:
                result = []
            elif args[:2] == ['ip', '-j']:
                result = self.rules
            else:
                result = {}
            return subprocess.CompletedProcess(args, 0, json.dumps(result), '')
        self.execute = execute
        for name, kwargs in [('call', {'side_effect': execute}), ('tun_options', {'return_value': self.options})]:
            handle = patch.object(net, name, **kwargs)
            handle.start()
            self.addCleanup(handle.stop)

    def test_real_iproute2_json_removes_both_fallback_and_nop_rules(self):
        net.begin_stop()
        net.cleanup()
        deleted = [args for args in self.calls if args[:4] in (['ip', '-4', 'rule', 'delete'], ['ip', '-6', 'rule', 'delete'])]
        self.assertEqual(len(deleted), 8)
        for family in ('-4', '-6'):
            nop = next(args for args in deleted if args[1] == family and args[5] == '20222')
            fallback = next(args for args in deleted if args[1] == family and args[5] == '42020')
            self.assertEqual(nop[-2:], ['type', 'nop'])
            self.assertIn('not', fallback)
            self.assertEqual(fallback[fallback.index('fwmark') + 1], '0x6e02/0xffffffff')

    def test_rules_with_same_priority_but_different_mark_are_not_deleted(self):
        self.rules.insert(0, {'priority': 20220, 'src': 'all', 'fwmark': '0x99', 'goto': 20222})
        net.cleanup()
        deleted = [args for args in self.calls if args[:4] == ['ip', '-4', 'rule', 'delete'] and args[5] == '20220']
        self.assertEqual(len(deleted), 1)
        self.assertIn('0x6e02/0xffffffff', deleted[0])
        self.assertEqual(deleted[0][-2:], ['goto', '20222'])

    def test_restricted_or_partial_mark_rules_do_not_match_nara_ownership(self):
        base = self.rules[1]
        for extra in ({'fwmask': '0xff'}, {'src': '192.0.2.1', 'srclen': 32}, {'iif': 'other0'},
                      {'not': None}, {'protocol': 'static'}, {'suppress_prefixlen': 0}):
            with self.subTest(extra=extra):
                self.assertFalse(net.owns_rule({**base, **extra}, self.options))

    def test_ambiguous_rule_with_same_mark_and_interface_condition_is_preserved(self):
        self.rules.insert(0, {**self.rules[1], 'iif': 'other0'})
        with self.assertRaisesRegex(NavaError, 'Ambiguous routing rules'):
            net.cleanup()
        self.assertFalse(any(args[:4] == ['ip', '-4', 'rule', 'delete'] for args in self.calls))

    def test_ambiguous_nop_with_additional_mark_is_preserved(self):
        self.rules.insert(0, {**self.rules[2], 'fwmark': '0x99'})
        with self.assertRaisesRegex(NavaError, 'Ambiguous routing rules'):
            net.cleanup()
        self.assertFalse(any(args[:4] == ['ip', '-4', 'rule', 'delete'] for args in self.calls))

    def test_repeated_stop_preserves_pending_ownership_after_nft_removed(self):
        net.begin_stop()
        previous = m.read_json(net.RUN / 'network-stop.json')
        self.document = {'nftables': []}
        with patch.object(net, 'tun_options', return_value={'unrelated': True}):
            net.begin_stop()
        self.assertEqual(m.read_json(net.RUN / 'network-stop.json'), previous)
        net.cleanup()
        self.assertTrue(any(args[0] == 'conntrack' for args in self.calls))

    def test_stale_nara_include_does_not_authorize_foreign_shared_table_removal(self):
        self.document['nftables'][1]['rule']['expr'] = [{'match': {'right': 'other0'}}]
        net.FW4_INCLUDE.write_text('iifname "nava0" accept comment "%s"' % net.COMMENT)
        net.begin_stop()
        net.cleanup()
        self.assertNotIn(['nft', 'delete', 'table', 'inet', 'sing-box'], self.calls)
        self.assertFalse(net.FW4_INCLUDE.exists())


if __name__ == '__main__':
    unittest.main()
