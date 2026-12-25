"""Bound system DNS lookups without changing the router's DNS configuration."""
import ipaddress
import json
import re
import secrets
import socket
import struct
import subprocess
import sys
import time


_LOOKUP = """import json, socket, sys
host, port, family, kind = json.load(sys.stdin)
try:
    print(json.dumps(socket.getaddrinfo(host, port, family=family, type=kind)))
except OSError:
    sys.exit(1)
"""


def getaddrinfo(host, port, *, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM, timeout=5.0):
    """Return socket address records, or raise OSError within a bounded time.

    libc resolver calls have no per-call timeout. A timed thread would keep
    running and prevent a test worker from exiting, so hostname lookups run
    in a child process which subprocess.run kills and reaps on timeout.
    Numeric hosts take the local, non-DNS fast path.
    """
    if not isinstance(host, str) or not host or len(host) > 253:
        raise OSError("Invalid lookup hostname.")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise OSError("Invalid lookup port.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return socket.getaddrinfo(host, port, family=family, type=type, flags=socket.AI_NUMERICHOST)
    try:
        result = subprocess.run([sys.executable, '-B', '-c', _LOOKUP],
                                input=json.dumps([host, port, family, type]),
                                capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            raise OSError("System DNS lookup failed.")
        records = json.loads(result.stdout)
        if not isinstance(records, list) or not records:
            raise ValueError()
        return [(row[0], row[1], row[2], row[3], tuple(row[4])) for row in records]
    except subprocess.TimeoutExpired:
        raise OSError("System DNS lookup timed out.") from None
    except (ValueError, TypeError, IndexError):
        raise OSError("System DNS lookup returned no usable addresses.") from None


def bootstrap_servers(dns, preferred=None):
    """Find numeric public TCP/UDP DNS upstreams already named by the profile."""
    if isinstance(preferred, dict):
        preferred = preferred.get("server")
    servers = []
    for server in (dns or {}).get("servers", []):
        transport = server.get("type")
        address = server.get("server")
        if (transport not in ("tcp", "udp") or server.get("detour") not in (None, "", "direct", "proxy")
                or not isinstance(address, str)
                or set(server) - {"type", "tag", "server", "server_port", "detour", "domain_resolver", "domain_strategy"}):
            continue
        try:
            address = ipaddress.ip_address(address)
        except ValueError:
            continue
        port = server.get("server_port", 53)
        if (not address.is_global or address.is_multicast or getattr(address, "scope_id", None)
                or type(port) is not int or not 1 <= port <= 65535):
            continue
        servers.append((server.get("tag") != preferred, (str(address), port, transport)))
    return list(dict.fromkeys(server for _, server in sorted(servers, key=lambda entry: entry[0])))


def _public_name(host):
    labels = host.removesuffix(".").lower().encode("idna").split(b".")
    if (len(labels) < 2 or sum(map(len, labels)) + len(labels) > 254
            or labels[-1] in {b"alt", b"corp", b"example", b"internal", b"invalid", b"lan", b"local", b"localhost", b"onion", b"test"}
            or labels[-2:] == [b"home", b"arpa"]
            or not all(re.fullmatch(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError("Not a public VPN hostname.")
    return tuple(labels)


def _dns_name(message, offset):
    labels, end = [], None
    while True:
        length = message[offset]
        if length == 0:
            return tuple(labels), (offset + 1 if end is None else end)
        if length & 0xC0 == 0xC0:
            target = ((length & 0x3F) << 8) | message[offset + 1]
            if target < 12 or target >= offset:
                raise ValueError("Invalid DNS name pointer.")
            if end is None:
                end = offset + 2
            offset = target
            continue
        if length > 63 or offset + 1 + length > len(message) or len(labels) >= 127:
            raise ValueError("Invalid DNS label.")
        labels.append(message[offset + 1:offset + 1 + length].lower())
        offset += length + 1


def _dns_answers(message, transaction, name, query_type):
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", message)
    if ident != transaction or questions != 1 or (flags & 0xFA0F) != 0x8000:
        return []
    question, position = _dns_name(message, 12)
    if question != name or struct.unpack_from("!2H", message, position) != (query_type, 1):
        return []
    position += 4
    aliases, records = {}, {}
    for _ in range(answers):
        owner, position = _dns_name(message, position)
        kind, klass, _, length = struct.unpack_from("!HHIH", message, position)
        start = position + 10
        position = start + length
        if position > len(message):
            raise ValueError("Incomplete DNS answer.")
        if klass == 1 and kind == 5:
            target, end = _dns_name(message, start)
            if end != position:
                raise ValueError("Invalid DNS alias.")
            aliases[owner] = target
        if klass == 1 and kind == query_type and length == (4 if query_type == 1 else 16):
            address = ipaddress.ip_address(message[start:position])
            if address.is_global and not address.is_multicast:
                records.setdefault(owner, []).append(str(address))
    visited = set()
    while name in aliases and name not in visited:
        visited.add(name)
        name = aliases[name]
    return records.get(name, [])


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("VPN endpoint DNS lookup timed out.")
    return seconds


def _receive_exact(connection, length, deadline):
    result = bytearray()
    while len(result) < length:
        connection.settimeout(_remaining(deadline))
        part = connection.recv(length - len(result))
        if not part:
            raise OSError("Incomplete TCP DNS response.")
        result.extend(part)
    return bytes(result)


def _exchange(query, server, interface, mark, deadline):
    address, port, transport = server
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM) as connection:
        if interface and hasattr(socket, "SO_BINDTODEVICE"):
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        if mark and sys.platform == "linux":
            # Python on OpenWrt does not always export Linux SO_MARK.
            connection.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_MARK", 36), mark)
        connection.settimeout(_remaining(deadline))
        connection.connect((address, port))
        connection.settimeout(_remaining(deadline))
        if transport == "tcp":
            connection.sendall(struct.pack("!H", len(query)) + query)
            length = struct.unpack("!H", _receive_exact(connection, 2, deadline))[0]
            return _receive_exact(connection, length, deadline)
        connection.sendall(query)
        return connection.recv(4096)


def bootstrap_lookup(host, servers, *, ipv6, interface=None, mark=None, timeout=4.0):
    """Use only the profile's public upstreams to bootstrap this VPN hostname."""
    name = _public_name(host)
    if not servers:
        return None
    deadline = time.monotonic() + timeout
    wire_name = b"".join(bytes([len(label)]) + label for label in name) + b"\0"
    for query_type in ((1, 28) if ipv6 else (1,)):
        for server in servers:
            try:
                remaining = _remaining(deadline)
                attempt_end = min(deadline, time.monotonic() + min(1.5, remaining))
                transaction = secrets.randbits(16)
                query = struct.pack("!6H", transaction, 0x0100, 1, 0, 0, 0) + wire_name + struct.pack("!2H", query_type, 1)
                response = _exchange(query, server, interface, mark, attempt_end)
                if server[2] == "udp" and response[:2] == query[:2] and len(response) >= 4 and response[2] & 2:
                    response = _exchange(query, (*server[:2], "tcp"), interface, mark, attempt_end)
                answers = _dns_answers(response, transaction, name, query_type)
                if answers:
                    return answers[0]
            except (OSError, ValueError, IndexError, struct.error):
                if time.monotonic() >= deadline:
                    return None
    return None
