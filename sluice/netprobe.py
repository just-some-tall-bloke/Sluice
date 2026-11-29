"""Marked, device-bound network probes; TLS verification is always enabled."""
import http.client
import ipaddress
import json
import socket
import ssl
import time

import dns.message


def marked_socket(family, kind, mark=0, interface=None, timeout=3):
    connection = socket.socket(family, kind)
    connection.settimeout(timeout)
    if mark:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    if interface:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b'\0')
    return connection


def dns_exchange(query, resolver, mark=0, interface=None, timeout=2):
    address = ipaddress.ip_address(resolver)
    if mark and address.version != 4:
        raise ValueError('VPN-specific DNS uses IPv4 while selective IPv6 is disabled')
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    packet = query.to_wire()
    with marked_socket(family, socket.SOCK_DGRAM, mark, interface, timeout) as connection:
        connection.connect((str(address), 53))
        connection.send(packet)
        wire = connection.recv(65535)
    response = dns.message.from_wire(wire)
    if not query.is_response(response):
        raise ValueError('Upstream DNS response does not match the query')
    if response.flags & 0x200:
        import struct
        with marked_socket(family, socket.SOCK_STREAM, mark, interface, timeout) as connection:
            connection.connect((str(address), 53))
            connection.sendall(struct.pack('!H', len(packet)) + packet)
            def read_exact(length):
                result = b''
                while len(result) < length:
                    part = connection.recv(length - len(result))
                    if not part:
                        raise ConnectionError('Truncated upstream TCP DNS response')
                    result += part
                return result
            length = struct.unpack('!H', read_exact(2))[0]
            response = dns.message.from_wire(read_exact(length))
            if not query.is_response(response):
                raise ValueError('Upstream TCP DNS response does not match')
    return response


def exit_probe(mark=0, interface=None):
    host = 'api.country.is'
    started = time.monotonic()
    # Only the probe hostname is resolved on WAN; the HTTPS socket itself is
    # marked and device-bound, and cannot silently move to another egress.
    addresses = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    last_error = None
    for _, _, _, _, destination in addresses[:2]:
        connection = None
        try:
            connection = marked_socket(socket.AF_INET, socket.SOCK_STREAM, mark, interface, 3)
            connection.connect(destination)
            with ssl.create_default_context().wrap_socket(connection, server_hostname=host) as tls:
                tls.sendall(f'GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n\r\n'.encode())
                response = http.client.HTTPResponse(tls)
                response.begin()
                if response.status != 200:
                    raise ValueError('Public IP probe returned an HTTP error')
                data = json.loads(response.read(8192))
                address = ipaddress.ip_address(data['ip'])
                if not address.is_global:
                    raise ValueError('Public IP probe returned a non-public address')
                return {'ip': str(address), 'country': data.get('country'),
                        'latency_ms': round((time.monotonic() - started) * 1000, 1), 'checked_at': time.time()}
        except (OSError, ValueError, KeyError) as error:
            last_error = error
            if connection:
                connection.close()
    raise RuntimeError('Public exit probe unavailable') from last_error
