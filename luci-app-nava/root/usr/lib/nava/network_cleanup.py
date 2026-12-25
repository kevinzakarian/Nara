"""Remove only Nava's residual TUN resources after its core has exited."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from subscription import NavaError

RUN = Path('/var/run/nava')
CONFIG = Path('/etc/nava/config.json')
PROC = Path('/proc')
CORE = '/usr/lib/nava/core/sing-box'
FW4_INCLUDE = Path('/etc/nftables.d/0-sing-box-auto-redirect.nft')
INTERFACE = 'nava0'
COMMENT = '!sing-box: Accept traffic from tun'


def call(args):
    from manager import ip_command
    args = ip_command(args)
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        raise NavaError('Network cleanup could not run %s. Check the installed dependencies.' % args[0]) from None


def read_command(args):
    result = call(args)
    if result.returncode:
        raise NavaError('Cannot inspect the router network state with %s.' % args[0])
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise NavaError('Invalid network state from %s. No unverified rules were removed.' % args[0]) from None


def core_pids(other=False):
    from dns_forwarding import RUNTIME_CONFIG
    own_configs = {os.fsencode(CONFIG), os.fsencode(RUN / RUNTIME_CONFIG)}
    pids = []
    for path in PROC.glob('[0-9]*/cmdline'):
        try:
            words = path.read_bytes().split(b'\0')
            executable = words[0].decode()
            if Path(executable).name != 'sing-box' or b'run' not in words:
                continue
            ours = executable == CORE and bool(own_configs.intersection(words))
            if ours != other:
                pids.append(int(path.parent.name))
        except (OSError, ValueError, UnicodeError):
            continue
    return pids


def contains_interface(value):
    if isinstance(value, dict):
        return any(contains_interface(child) for child in value.values())
    if isinstance(value, list):
        return any(contains_interface(child) for child in value)
    return value == INTERFACE


def nft_resources(document):
    own_table, fw4_rules = False, []
    for item in document.get('nftables', []):
        for kind, value in item.items():
            if not isinstance(value, dict):
                continue
            if value.get('family') == 'inet' and value.get('table') == 'sing-box' and contains_interface(value):
                own_table = True
            if kind == 'rule' and value.get('family') == 'inet' and value.get('table') == 'fw4' and value.get('chain') in {'input', 'forward'} and value.get('comment') == COMMENT and contains_interface(value) and isinstance(value.get('handle'), int):
                fw4_rules.append((value['chain'], value['handle']))
    return own_table, fw4_rules


def owns_include():
    try:
        content = FW4_INCLUDE.read_text()
    except OSError:
        return False
    return ('iifname "nava0"' in content or 'oifname "nava0"' in content) and COMMENT in content


def tun_options():
    from manager import read_json
    tun = next((item for item in read_json(CONFIG, {}).get('inbounds', []) if item.get('type') == 'tun' and item.get('interface_name') == INTERFACE), {})
    return {'table': tun.get('iproute2_table_index', 2022), 'priority': tun.get('iproute2_rule_index', 9000),
            'fallback': tun.get('auto_redirect_iproute2_fallback_rule_index', 32768),
            'marks': [tun.get('auto_redirect_input_mark', '0x2023'), tun.get('auto_redirect_output_mark', '0x2024'), tun.get('auto_redirect_reset_mark', '0x2025')]}


def begin_stop():
    from manager import atomic_json, read_json
    table, rules = nft_resources(read_command(['nft', '-j', 'list', 'ruleset']))
    owned = table or bool(rules) or owns_include()
    previous = read_json(RUN / 'network-stop.json', {})
    # A previous attempt can remove NFT rules successfully and then fail on
    # policy routing or conntrack. A second stop must retain that ownership.
    if not owned and isinstance(previous, dict) and previous.get('owned') is True:
        return
    atomic_json(RUN / 'network-stop.json', {'owned': owned, 'options': tun_options()})


def inverted(rule):
    # iproute2 JSON encodes flag presence as null, not a boolean value.
    return 'not' in rule and rule['not'] is not False


def nop(rule):
    return ('nop' in rule and rule['nop'] is not False) or rule.get('action') == 'nop'


def mark_number(value):
    try:
        return int(str(value), 0)
    except (ValueError, TypeError):
        return None


def owns_rule(rule, options):
    """Exact rules emitted for this generated mark-mode TUN, not a range wipe."""
    allowed = {'priority', 'src', 'dst', 'fwmark', 'fwmask', 'table', 'goto', 'not', 'nop', 'action', 'protocol', 'unresolved'}
    if (set(rule) - allowed or rule.get('src', 'all') != 'all' or rule.get('dst', 'all') != 'all'
            or rule.get('protocol') not in (None, 0, 'unspec', 'kernel')):
        return False
    priority, table_id = options['priority'], options['table']
    if rule.get('priority') == priority + 2:
        return nop(rule) and not inverted(rule) and not {'fwmark', 'fwmask', 'table', 'goto'} & set(rule)
    mark = mark_number(rule.get('fwmark'))
    input_mark, output_mark = (mark_number(value) for value in options['marks'][:2])
    if mark is None or mark_number(rule.get('fwmask', '0xffffffff')) != 0xffffffff or nop(rule):
        return False
    if rule.get('priority') == priority and rule.get('goto') == priority + 2:
        return mark == output_mark and not inverted(rule) and 'table' not in rule and rule.get('action') in (None, 'goto')
    if 'goto' in rule or rule.get('action') not in (None, 'to_tbl', 'unicast'):
        return False
    return str(rule.get('table')) == str(table_id) and (
        (rule.get('priority') == priority + 1 and mark == input_mark and not inverted(rule)) or
        (rule.get('priority') == options['fallback'] and mark == output_mark and inverted(rule)))


def rule_delete_args(family, rule):
    # Priority is not unique. Include the selectors and action so a different
    # mark or routing table at the same priority cannot be removed instead.
    args = ['ip', family, 'rule', 'delete', 'priority', str(rule['priority']), 'from', 'all', 'to', 'all']
    if inverted(rule):
        args += ['not']
    if 'fwmark' in rule:
        args += ['fwmark', '%s/0xffffffff' % rule['fwmark']]
    if rule.get('table') is not None:
        args += ['table', str(rule['table']), 'type', 'unicast']
    elif 'goto' in rule:
        args += ['goto', str(rule['goto'])]
    elif nop(rule):
        args += ['type', 'nop']
    if rule.get('protocol') is not None:
        args += ['protocol', str(rule['protocol'])]
    return args


def deletion_conflicts(rule, other):
    """Guard selectors iproute2 cannot express as an explicit absence.

    For example, omitting iif during deletion can still match an iif-specific
    foreign rule. Linux also does not compare every flag/goto attribute when
    finding the rule to delete, so reserved priorities alone are insufficient.
    """
    if rule.get('priority') != other.get('priority'):
        return False
    if 'fwmark' in rule and (mark_number(rule['fwmark']) != mark_number(other.get('fwmark'))
                            or mark_number(other.get('fwmask', '0xffffffff')) != 0xffffffff):
        return False
    if 'table' in rule:
        return str(rule['table']) == str(other.get('table')) and other.get('action') in (None, 'to_tbl', 'unicast') and not nop(other) and 'goto' not in other
    if 'goto' in rule:
        return 'goto' in other
    return nop(rule) and nop(other)


def delete_connections(filters):
    result = call(['conntrack', *filters])
    # conntrack returns 1 for an empty deletion; actual errors remain visible.
    if result.returncode and '0 flow entries' not in result.stderr:
        raise NavaError('Could not clear Nava connection state. Check conntrack and retry disconnect.')


def cleanup():
    from manager import atomic_json, read_json
    # procd's delete request can return before SIGTERM cleanup finishes.
    deadline = time.monotonic() + 15
    while core_pids():
        if time.monotonic() >= deadline:
            raise NavaError('The Nava core is still stopping. Network rules were left intact; retry disconnect.')
        time.sleep(.2)
    if core_pids(other=True):
        raise NavaError('Another sing-box service is running. Shared network rules were left intact.')
    document = read_command(['nft', '-j', 'list', 'ruleset'])
    table, rules = nft_resources(document)
    include = owns_include()
    previous = read_json(RUN / 'network-stop.json', {})
    if not isinstance(previous, dict):
        previous = {}
    owned = table or bool(rules) or include or previous.get('owned', False)
    options = previous.get('options', tun_options())
    if owned:
        if not isinstance(options, dict):
            raise NavaError('Unexpected Nava route identifiers. Router routes were left intact.')
        table_id, priority, fallback = (options.get(key) for key in ('table', 'priority', 'fallback'))
        if not all(type(value) is int and 0 < value <= 0xfffffffd for value in (table_id, priority, fallback)) or table_id in {253, 254, 255}:
            raise NavaError('Unexpected Nava route identifiers. Router routes were left intact.')
        marks = options.get('marks')
        if not isinstance(marks, list) or len(marks) != 3 or not all(re.fullmatch(r'0x[0-9a-fA-F]{1,8}', str(mark)) and mark_number(mark) for mark in marks):
            raise NavaError('Unexpected Nava connection mark. Connection state was left intact.')
    # A stale NARA fw4 include is not proof that today's shared table belongs
    # to NARA. Only a reference inside the table itself authorizes deletion.
    if table:
        present = any(item.get('table', {}).get('family') == 'inet' and item.get('table', {}).get('name') == 'sing-box' for item in document.get('nftables', []))
        if present and call(['nft', 'delete', 'table', 'inet', 'sing-box']).returncode:
            raise NavaError('Could not remove the remaining Nava redirect table.')
    for chain, handle in rules:
        if call(['nft', 'delete', 'rule', 'inet', 'fw4', chain, 'handle', str(handle)]).returncode:
            raise NavaError('Could not remove a remaining Nava firewall rule.')
    if include:
        FW4_INCLUDE.unlink()
    if owned:
        links = read_command(['ip', '-j', 'link', 'show'])
        tunnel_present = any(link.get('ifname') == INTERFACE for link in links)
        for family in ('-4', '-6'):
            family_rules = read_command(['ip', '-j', family, 'rule', 'show'])
            ours = [rule for rule in family_rules if owns_rule(rule, options)]
            foreign = [rule for rule in family_rules if not owns_rule(rule, options)]
            if any(deletion_conflicts(rule, other) for rule in ours for other in foreign):
                raise NavaError('A router policy rule conflicts with Nava cleanup. Ambiguous routing rules were left intact.')
            for rule in ours:
                if call(rule_delete_args(family, rule)).returncode:
                    raise NavaError('Could not remove a remaining Nava routing rule.')
            # Never flush main/default or another interface's routes.
            # A nonpersistent TUN disappears with its process; its interface
            # routes disappear too. ip rejects a dev filter for a gone link.
            if tunnel_present and call(['ip', family, 'route', 'flush', 'table', str(table_id), 'dev', INTERFACE]).returncode:
                raise NavaError('Could not remove remaining Nava tunnel routes.')
            for mark in options['marks']:
                delete_connections(['-f', 'ipv4' if family == '-4' else 'ipv6', '-D', '--mark', str(mark) + '/0xffffffff'])
            # Old 1.14 native DNS redirects may be unmarked. Match only NAT
            # DNS flows whose reply source is Nava's virtual DNS address.
            for protocol in ('udp', 'tcp'):
                delete_connections(['-f', 'ipv4' if family == '-4' else 'ipv6', '-D', '-p', protocol,
                                    '--dport', '53', '--dst-nat', '--reply-src',
                                    '198.18.0.2' if family == '-4' else 'fdfe:dcba:9876::2'])
    atomic_json(RUN / 'network-stop.json', {})
    atomic_json(RUN / 'network-status.json', {'state': 'off'})


def prepare_start():
    if core_pids():
        return
    cleanup()
    document = read_command(['nft', '-j', 'list', 'ruleset'])
    if any(item.get('table', {}).get('family') == 'inet' and item.get('table', {}).get('name') == 'sing-box' for item in document.get('nftables', [])):
        # Upstream uses one fixed table name. Do not let a new core replace
        # a leftover table whose ownership was not verified as Nava's.
        raise NavaError('A redirect table from another sing-box service remains. Stop or clean that service before starting Nava.')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:] == ['begin-stop']:
            begin_stop()
        elif sys.argv[1:] == ['cleanup']:
            cleanup()
        elif sys.argv[1:] == ['prepare-start']:
            prepare_start()
        else:
            raise NavaError('Invalid network lifecycle action.')
    except NavaError as exc:
        from manager import atomic_json
        atomic_json(RUN / 'network-status.json', {'state': 'error', 'message': str(exc)})
        print(str(exc), file=sys.stderr)
        sys.exit(1)
