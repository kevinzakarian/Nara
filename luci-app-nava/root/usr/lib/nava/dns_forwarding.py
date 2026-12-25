"""Temporary dnsmasq forwarding, owned by the Nava service, never UCI edits."""
import fcntl
import fnmatch
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid

from subscription import NavaError

RUN = Path('/var/run/nava')
CONFIG_DIR = Path('/var/etc')
CONFIG = Path('/etc/nava/config.json')
RUNTIME_CONFIG = 'sing-box-local.json'
LOCAL_CONFIG = 'dnsmasq-local.conf'
LOCAL_PORT = 15354
SYSTEM_RESOLV = Path('/etc/resolv.conf')
WAN_RESOLV = Path('/tmp/resolv.conf.d/resolv.conf.auto')
DNSMASQ = '/usr/sbin/dnsmasq'
MARKER = '# Managed by Nava; removed on disconnect.\n'
CONTENT = MARKER + 'no-resolv\nserver=/#/127.0.0.1#15353\n'

# The private instance serves only DNS. Do not copy DHCP, TFTP, listeners,
# UBus registration, scripts, or the forwarding fragment owned by Nava.
LOCAL_DNS_OPTIONS = {
    'addn-hosts', 'address', 'all-servers', 'bogus-nxdomain', 'bogus-priv',
    'cache-size', 'cname', 'dns-forward-max', 'dns-rr',
    'dnssec', 'dnssec-check-unsigned', 'domain', 'domain-needed', 'edns-packet-max',
    'expand-hosts', 'filter-a', 'filter-aaaa', 'filter-rr', 'host-record', 'hostsdir',
    'interface-name', 'local', 'local-ttl', 'localise-queries', 'max-cache-ttl', 'max-ttl', 'min-cache-ttl',
    'mx-host', 'neg-ttl', 'no-hosts', 'no-negcache', 'no-poll', 'no-resolv',
    'ptr-record', 'rebind-domain-ok', 'rebind-localhost-ok', 'resolv-file',
    'server', 'servers-file', 'srv-host', 'stop-dns-rebind', 'strict-order',
    'synth-domain', 'trust-anchor', 'txt-record'
}


def config_lines(content):
    return [line for raw in content.splitlines()
            if (line := raw.strip().removeprefix('--')) and not line.startswith('#')]


def system_dnsmasq_config():
    candidates = []
    for path in sorted(CONFIG_DIR.glob('dnsmasq.conf*')):
        lines = config_lines(path.read_text())
        if any(line.startswith('port=') and line != 'port=53' for line in lines):
            continue
        if 'except-interface=lo' not in lines:
            candidates.append((path, lines))
    for choices in ([path for path, lines in candidates if 'interface=lo' in lines],
                    [path for path, lines in candidates if not any(x.startswith('interface=') for x in lines)],
                    [path for path, _ in candidates]):
        if len(choices) == 1:
            return choices[0]
        if choices:
            break
    raise NavaError('Could not identify the router DNS instance for subscription-local DNS.')


def dnsmasq_include_files(directory, filters):
    for path in sorted(directory.iterdir()) if directory.is_dir() else ():
        if not path.is_file() or path.name.startswith('.') or path.name.endswith('~'):
            continue
        includes = [pattern for pattern in filters if pattern.startswith('*')]
        excludes = [suffix for suffix in filters if not suffix.startswith('*')]
        if (not includes or any(fnmatch.fnmatch(path.name, pattern) for pattern in includes)) and not any(
                path.name.endswith(suffix) for suffix in excludes):
            yield path


def local_dns_options(path, stack=()):
    resolved = path.resolve()
    if resolved in stack or len(stack) >= 16:
        raise NavaError('The router DNS configuration has a recursive include.')
    if not path.is_file():
        return
    content = path.read_text()
    if content.startswith(MARKER):
        return
    for line in config_lines(content):
        name, _, value = line.partition('=')
        value = value.strip().strip('"\'')
        if name == 'conf-file' and value:
            yield from local_dns_options(Path(value), (*stack, resolved))
        elif name == 'conf-dir' and value:
            directory, *filters = value.split(',')
            for included in dnsmasq_include_files(Path(directory), filters):
                yield from local_dns_options(included, (*stack, resolved))
        elif name in LOCAL_DNS_OPTIONS:
            if name == 'resolv-file' and Path(value).resolve() == SYSTEM_RESOLV.resolve():
                # The OpenWrt stub file lists dnsmasq itself. Its generated
                # WAN resolv file lists the upstream servers on the router.
                line = 'resolv-file=' + str(WAN_RESOLV)
            yield line


def local_dns_config():
    options = list(local_dns_options(system_dnsmasq_config()))
    if 'no-resolv' not in options and not any(line.startswith('resolv-file=') for line in options):
        options.append('resolv-file=' + str(WAN_RESOLV))
    return '\n'.join([
        'port=' + str(LOCAL_PORT), 'listen-address=127.0.0.1', 'bind-interfaces',
        'user=dnsmasq', 'group=dnsmasq', 'dns-loop-detect', *options, '',
    ])


def bridge_local_dns(config, dnsmasq_uid):
    """Keep the original policy and give its local tags a DNS path of their own."""
    for server in config['dns']['servers']:
        if server.get('type') == 'local':
            if set(server) - {'type', 'tag', 'prefer_go'}:
                raise NavaError('This subscription uses local DNS options that OpenWrt cannot forward. Choose a DNS override or ask the provider for a compatible profile.')
            server.update(type='tcp', server='127.0.0.1', server_port=LOCAL_PORT)
            server.pop('prefer_go', None)
    tun = next(item for item in config['inbounds'] if item['tag'] == 'tun-in')
    # The companion's WAN queries must never reach the same TUN DNS rule
    # that sent the original request to the companion.
    tun['exclude_uid'] = sorted({*tun.get('exclude_uid', []), dnsmasq_uid})
    return config


def prepare_local_dns():
    from manager import CORE, atomic_bytes, atomic_json, check_config, command, read_json
    config = read_json(CONFIG, {})
    if not (has_forwarder(config) and any(x.get('type') == 'local' for x in config.get('dns', {}).get('servers', []))):
        return CONFIG
    try:
        user = pwd.getpwnam('dnsmasq')
    except KeyError:
        raise NavaError('Could not identify the OpenWrt dnsmasq user for subscription-local DNS.') from None
    if not user.pw_uid:
        raise NavaError('The local DNS forwarder requires the regular OpenWrt dnsmasq user.')
    local_config, runtime = RUN / LOCAL_CONFIG, RUN / RUNTIME_CONFIG
    if listening(LOCAL_PORT):
        raise NavaError('The local DNS port is already in use. Retry after disconnecting NARA.')
    atomic_bytes(local_config, local_dns_config().encode())
    if command([DNSMASQ, '--test', '--conf-file=' + str(local_config)], timeout=5).returncode:
        raise NavaError('Could not validate the router settings for subscription-local DNS.')
    atomic_json(runtime, bridge_local_dns(config, user.pw_uid))
    check_config(CORE, runtime)
    return runtime


def has_forwarder(config):
    return any(item.get('tag') == 'nava-dns-in' for item in config.get('inbounds', []))


def directories():
    """OpenWrt 24.10 uses a different conf-dir for each dnsmasq instance."""
    result = set()
    for config in CONFIG_DIR.glob('dnsmasq.conf*'):
        for line in config_lines(config.read_text()):
            if line.startswith('conf-dir='):
                directory = line.split('=', 1)[1].split(',', 1)[0].strip().strip('"\'')
                if directory.startswith('/'):
                    result.add(Path(directory))
    if not result:
        raise NavaError('Cannot locate the active dnsmasq configuration. DNS override was not applied.')
    return result


def restart():
    result = subprocess.run(['/etc/init.d/dnsmasq', 'restart'], capture_output=True, timeout=25)
    if result.returncode:
        raise NavaError('dnsmasq could not restart. The DNS override was rolled back.')


def status(state, message='', generation=None):
    from manager import atomic_json, read_json
    with (RUN / 'dns.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if generation is None or read_json(RUN / 'dns-generation.json') == generation:
            atomic_json(RUN / 'dns-status.json', {'state': state, 'message': message})


def arm():
    from manager import atomic_json
    RUN.mkdir(parents=True, exist_ok=True, mode=0o700)
    generation = uuid.uuid4().hex
    with (RUN / 'dns.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        atomic_json(RUN / 'dns-generation.json', generation)
        atomic_json(RUN / 'dns-status.json', {'state': 'starting'})
    return generation


def current(generation):
    from manager import read_json
    return read_json(RUN / 'dns-generation.json') == generation


def write_forwarding(path, content):
    """Install a complete fragment even if dnsmasq reloads concurrently."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.nava-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            out.write(content)
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def update(enabled, generation=None):
    from manager import atomic_json, read_json
    RUN.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (RUN / 'dns.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if generation is not None and not current(generation):
            return False
        previous = read_json(RUN / 'dns-files.json', [])
        if not isinstance(previous, list):
            previous = []
        owned = {Path(path) for path in previous if isinstance(path, str) and Path(path).name == 'nava.conf'}
        if not enabled:
            # A crash between writing a file and saving the manifest must not
            # leave router DNS pointed at a stopped listener indefinitely.
            try:
                candidates = {directory / 'nava.conf' for directory in directories()}
            except NavaError:
                candidates = set()
            owned |= candidates
        desired = {directory / 'nava.conf' for directory in directories()} if enabled else set()
        changed, originals = False, {}
        pending = RUN / 'dns-reload-pending.json'

        def reload_if_pending():
            # A failed reload may leave the old daemon forwarding to a dead
            # listener although the fragment has already been removed. Keep
            # this intent across process exits and retry it on the next stop.
            if read_json(pending, False):
                restart()
                atomic_json(pending, False)

        try:
            for path in owned | desired:
                if path.is_symlink():
                    raise NavaError('The dnsmasq Nava forwarding file is a symlink. DNS override was not applied.')
                old = path.read_text() if path.exists() else None
                if old is not None and not old.startswith(MARKER):
                    if path in desired:
                        raise NavaError('A different nava.conf already exists in dnsmasq. DNS override was not applied.')
                    continue
                originals[path] = old
                wanted = CONTENT if path in desired else None
                if old == wanted:
                    continue
                atomic_json(pending, True)
                changed = True
                if wanted is None:
                    path.unlink(missing_ok=True)
                else:
                    write_forwarding(path, wanted)
            reload_if_pending()
            atomic_json(RUN / 'dns-files.json', sorted(map(str, desired)))
            return True
        except Exception:
            if not enabled:
                # Never put a dead DNS listener back during stop/Default.
                # Keep the manifest for a retry if filesystem removal failed.
                try:
                    removed = all(not path.exists() or not path.read_text().startswith(MARKER) for path in owned)
                except OSError:
                    removed = False
                if removed and read_json(pending, False):
                    try:
                        reload_if_pending()
                        atomic_json(RUN / 'dns-files.json', [])
                        return True
                    except Exception:
                        pass
                raise NavaError('DNS forwarding files were removed where possible, but dnsmasq could not reload. Retry disconnect.') from None
            if changed:
                atomic_json(pending, True)
                for path, old in originals.items():
                    if old is None:
                        path.unlink(missing_ok=True)
                    else:
                        write_forwarding(path, old)
                try:
                    reload_if_pending()
                except Exception:
                    pass
            raise


def needed():
    from manager import read_json
    return has_forwarder(read_json(CONFIG, {}))


def listening(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=1):
            return True
    except OSError:
        return False


def available():
    return listening(15353) and (not (RUN / LOCAL_CONFIG).exists() or listening(LOCAL_PORT))


def start_core():
    from manager import CORE
    for _ in range(10):
        if listening(LOCAL_PORT):
            os.execv(CORE, [str(CORE), 'run', '-c', str(RUN / RUNTIME_CONFIG)])
        time.sleep(1)
    raise NavaError('The subscription-local DNS resolver could not start.')


def reset():
    arm()
    update(False)
    for name in (LOCAL_CONFIG, RUNTIME_CONFIG):
        (RUN / name).unlink(missing_ok=True)
    status('off')


def watch(generation):
    stopping = False
    def stop(*_):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    status('starting', generation=generation)
    try:
        for _ in range(30):
            if stopping or not current(generation):
                return
            if available():
                break
            time.sleep(1)
        else:
            raise NavaError('The DNS listener did not start. DNS override was not applied.')
        if not update(True, generation):
            return
        status('ready', generation=generation)
        while not stopping and current(generation):
            time.sleep(3)
            # If the core stops unexpectedly, restore upstream DNS. Once
            # procd respawns it, forwarding is installed again.
            online = available()
            if not update(online, generation):
                break
            status('ready' if online else 'starting', generation=generation)
    except Exception as exc:
        status('error', str(exc) if isinstance(exc, NavaError) else 'DNS forwarding failed. Check dnsmasq and retry.', generation)
    finally:
        update(False, generation)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:] == ['needed']:
            sys.exit(0 if needed() else 1)
        elif sys.argv[1:] == ['reset']:
            reset()
        elif sys.argv[1:] == ['prepare-local']:
            print(prepare_local_dns())
        elif sys.argv[1:] == ['run-local-core']:
            start_core()
        elif sys.argv[1:] == ['arm']:
            print(arm())
        elif len(sys.argv) == 3 and sys.argv[1] == 'watch':
            watch(sys.argv[2])
    except (NavaError, OSError) as exc:
        message = str(exc) if isinstance(exc, NavaError) else 'Could not prepare the router DNS configuration.'
        status('error', message)
        print(message, file=sys.stderr)
        sys.exit(1)
