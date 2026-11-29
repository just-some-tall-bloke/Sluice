"""Strict, non-executing import of standard VPN client configurations.

Never execute an uploaded file. Build fresh native configurations from parsed
values; privilege-bearing hooks, external files and plugins are rejected.
"""
from dataclasses import dataclass
import base64
import ipaddress
import re
import shlex

from . import topology as topology_module


class InvalidConfig(ValueError):
    pass


@dataclass
class ImportedVPN:
    protocol: str
    native: str
    addresses: list[str]
    dns: list[str]
    endpoints: list[str]
    needs_credentials: bool = False
    warnings: tuple[str, ...] = ()


def text_input(value):
    if not isinstance(value, str) or not value.strip() or len(value.encode('utf-8')) > 131072:
        raise InvalidConfig('Configuration must contain 1–131072 UTF-8 bytes')
    if any(ord(char) < 32 and char not in '\r\n\t' for char in value):
        raise InvalidConfig('Control characters are not allowed')
    return value.replace('\r\n', '\n').replace('\r', '\n')


def wireguard_key(value):
    try:
        valid = len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, TypeError):
        valid = False
    if not valid:
        raise InvalidConfig('Invalid WireGuard key encoding or length')
    return value


def hostname(value):
    try:
        address = ipaddress.ip_address(value.strip('[]'))
    except ValueError:
        address = None
    if address is not None:
        if address.is_multicast or address.is_unspecified:
            raise InvalidConfig('Invalid endpoint address')
        return value
    if len(value) > 253 or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', value):
        raise InvalidConfig('Invalid endpoint hostname')
    if any(not label or len(label) > 63 or label.startswith('-') or label.endswith('-') for label in value.split('.')):
        raise InvalidConfig('Invalid endpoint hostname labels')
    return value.lower()


def integer(value, low, high, field):
    if not re.fullmatch(r'[0-9]+', value) or not low <= int(value) <= high:
        raise InvalidConfig(f'{field} must be an integer from {low} to {high}')
    return str(int(value))


def separated(values):
    return [part.strip() for value in values for part in value.split(',') if part.strip()]


def import_wireguard(value):
    sections = []
    current = None
    allowed = {
        'Interface': {'PrivateKey', 'Address', 'DNS', 'MTU', 'ListenPort', 'Table', 'SaveConfig'},
        'Peer': {'PublicKey', 'PresharedKey', 'AllowedIPs', 'Endpoint', 'PersistentKeepalive'},
    }
    repeatable = {'Address', 'DNS', 'AllowedIPs'}
    for raw in text_input(value).splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        if line in ('[Interface]', '[Peer]'):
            current = (line[1:-1], {})
            sections.append(current)
            continue
        if current is None or '=' not in line:
            raise InvalidConfig('Expected a WireGuard section or key=value')
        key, item = (part.strip() for part in line.split('=', 1))
        section, data = current
        if key not in allowed[section]:
            raise InvalidConfig(f'Unsupported WireGuard directive: {key}; executable hooks are forbidden')
        if key in data and key not in repeatable:
            raise InvalidConfig(f'Duplicate WireGuard directive: {key}')
        data.setdefault(key, []).append(item)
    if not sections or sections[0][0] != 'Interface' or sum(name == 'Interface' for name, _ in sections) != 1:
        raise InvalidConfig('Exactly one Interface must precede Peer sections')
    peers = [data for name, data in sections if name == 'Peer']
    if not 1 <= len(peers) <= 8:
        raise InvalidConfig('One to eight peers are supported')
    interface = sections[0][1]
    if not interface.get('PrivateKey') or not interface.get('Address'):
        raise InvalidConfig('PrivateKey and Address are required')
    addresses = []
    topology = topology_module.current()
    reserved = [topology['lan_cidr'], *topology['management_networks'], *topology['ssh_networks'],
                str(topology_module.TUNNEL_TRANSFER), '127.0.0.0/8', '::1/128']
    forbidden = [ipaddress.ip_network(item) for item in reserved]
    for item in separated(interface['Address']):
        try:
            address = ipaddress.ip_interface(item)
        except ValueError:
            raise InvalidConfig('Invalid tunnel interface address') from None
        if any(address.version == network.version and address.network.overlaps(network) for network in forbidden):
            raise InvalidConfig('Tunnel address overlaps management, LAN or loopback')
        addresses.append(str(address))
    try:
        dns = [str(ipaddress.ip_address(item)) for item in separated(interface.get('DNS', []))]
    except ValueError:
        raise InvalidConfig('DNS entries must be resolver IP addresses') from None
    if interface.get('SaveConfig', ['false'])[0].lower() not in ('false', 'no', '0'):
        raise InvalidConfig('SaveConfig must be disabled')
    table = interface.get('Table', ['off'])[0]
    if table not in ('auto', 'off') and not re.fullmatch(r'[0-9]{1,9}', table):
        raise InvalidConfig('Invalid routing table value')
    lines = ['[Interface]', 'PrivateKey = ' + wireguard_key(interface['PrivateKey'][0]),
             'Address = ' + ', '.join(addresses), 'Table = off']
    if 'MTU' in interface:
        lines.append('MTU = ' + integer(interface['MTU'][0], 1280, 1500, 'MTU'))
    if 'ListenPort' in interface:
        lines.append('ListenPort = ' + integer(interface['ListenPort'][0], 0, 65535, 'ListenPort'))
    endpoints = []
    seen_keys = set()
    for peer in peers:
        if not all(peer.get(field) for field in ('PublicKey', 'AllowedIPs', 'Endpoint')):
            raise InvalidConfig('Each client peer requires PublicKey, AllowedIPs and Endpoint')
        public_key = wireguard_key(peer['PublicKey'][0])
        if public_key in seen_keys:
            raise InvalidConfig('Duplicate peer public key')
        seen_keys.add(public_key)
        endpoint = peer['Endpoint'][0]
        match = re.fullmatch(r'(\[[0-9A-Fa-f:]+\]|[^:\s]+):([0-9]+)', endpoint)
        if not match:
            raise InvalidConfig('Endpoint must be host:port or [IPv6]:port')
        host, port = hostname(match[1]), integer(match[2], 1, 65535, 'Endpoint port')
        endpoint = f'{host}:{port}'
        try:
            networks = [str(ipaddress.ip_network(item, strict=False)) for item in separated(peer['AllowedIPs'])]
        except ValueError:
            raise InvalidConfig('Invalid peer AllowedIPs') from None
        lines += ['', '[Peer]', 'PublicKey = ' + public_key, 'AllowedIPs = ' + ', '.join(networks), 'Endpoint = ' + endpoint]
        if 'PresharedKey' in peer:
            lines.append('PresharedKey = ' + wireguard_key(peer['PresharedKey'][0]))
        if 'PersistentKeepalive' in peer:
            lines.append('PersistentKeepalive = ' + integer(peer['PersistentKeepalive'][0], 0, 65535, 'PersistentKeepalive'))
        endpoints.append(endpoint)
    warnings = ('Provider DNS and routing are managed by Sluice; host defaults are preserved.',)
    return ImportedVPN('wireguard', '\n'.join(lines) + '\n', addresses, dns, endpoints, warnings=warnings)


OPENVPN_FLAGS = {'client', 'tls-client', 'nobind', 'persist-key', 'persist-tun', 'remote-random',
                 'remote-random-hostname', 'auth-nocache', 'mute-replay-warnings', 'fast-io', 'pull'}
OPENVPN_INLINE = {'ca', 'cert', 'key', 'tls-auth', 'tls-crypt', 'tls-crypt-v2'}
OPENVPN_VALUES = {'proto', 'dev', 'dev-type', 'remote', 'resolv-retry', 'connect-retry',
                  'connect-timeout', 'server-poll-timeout', 'cipher', 'data-ciphers',
                  'data-ciphers-fallback', 'auth', 'verb', 'mute', 'reneg-sec', 'ping',
                  'ping-restart', 'keepalive', 'sndbuf', 'rcvbuf', 'tun-mtu', 'mssfix',
                  'key-direction', 'remote-cert-tls', 'verify-x509-name', 'tls-version-min',
                  'tls-cipher', 'tls-ciphersuites', 'peer-fingerprint', 'auth-user-pass',
                  'setenv', 'allow-compression'}
OPENVPN_MANAGED = {'route', 'route-ipv6', 'redirect-gateway', 'redirect-private', 'dhcp-option',
                   'route-nopull', 'route-noexec', 'auth-retry'}
OPENVPN_DANGEROUS = {'up', 'down', 'route-up', 'route-pre-down', 'ipchange', 'tls-verify',
                     'tls-crypt-v2-verify', 'plugin', 'config', 'cd', 'chroot', 'daemon',
                     'management', 'management-client', 'log', 'log-append', 'status',
                     'writepid', 'script-security', 'user', 'group', 'iproute', 'engine',
                     'providers', 'provider-path', 'askpass', 'auth-user-pass-verify',
                     'client-connect', 'client-disconnect', 'learn-address'}


def import_openvpn(value):
    output = []
    endpoints = []
    blocks = set()
    block = None
    needs_credentials = False
    managed = False
    for raw in text_input(value).splitlines():
        line = raw.strip()
        if block:
            if line == f'</{block}>':
                output.append(line)
                block = None
            elif '<' in line or '>' in line:
                raise InvalidConfig('Nested inline blocks are forbidden')
            else:
                output.append(line)
            continue
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('<'):
            match = re.fullmatch(r'<([a-z0-9-]+)>', line)
            if not match or match[1] not in OPENVPN_INLINE or match[1] in blocks:
                raise InvalidConfig('Unsupported or duplicate inline block')
            block = match[1]
            blocks.add(block)
            output.append(line)
            continue
        try:
            args = shlex.split(line, comments=True)
        except ValueError:
            raise InvalidConfig('Invalid quoted OpenVPN option') from None
        if not args:
            continue
        directive = args[0].removeprefix('--')
        values = args[1:]
        if directive in OPENVPN_DANGEROUS or directive in OPENVPN_INLINE:
            raise InvalidConfig(f'Forbidden directive or external file reference: {directive}')
        if directive in OPENVPN_MANAGED:
            managed = True
            continue
        if directive in OPENVPN_FLAGS:
            if values:
                raise InvalidConfig(f'{directive} takes no arguments')
            if directive not in {'client', 'tls-client', 'pull', 'auth-nocache'}:
                output.append(directive)
            continue
        if directive not in OPENVPN_VALUES:
            raise InvalidConfig(f'Unsupported OpenVPN directive: {directive}')
        if not values or len(values) > 4:
            if directive != 'auth-user-pass' or values:
                raise InvalidConfig(f'Invalid arguments for {directive}')
        if directive == 'auth-user-pass':
            if values:
                raise InvalidConfig('External auth files are forbidden; supply credentials separately')
            needs_credentials = True
            continue
        if directive == 'remote':
            if not 1 <= len(values) <= 3:
                raise InvalidConfig('Invalid remote directive')
            host = hostname(values[0])
            port = integer(values[1], 1, 65535, 'Remote port') if len(values) >= 2 else '1194'
            if len(values) == 3 and values[2] not in ('udp', 'udp4', 'udp6', 'tcp-client', 'tcp4-client', 'tcp6-client'):
                raise InvalidConfig('Unsupported remote transport')
            values = [host, port] + values[2:]
            endpoints.append(f'{host}:{port}')
        elif directive == 'proto' and values not in ([item] for item in ('udp', 'udp4', 'udp6', 'tcp-client', 'tcp4-client', 'tcp6-client')):
            raise InvalidConfig('Only UDP or TCP client transports are supported')
        elif directive in ('dev', 'dev-type'):
            if values[0] != 'tun' and not (directive == 'dev' and re.fullmatch(r'tun[0-9]{1,3}', values[0])):
                raise InvalidConfig('Only layer-3 tun devices are supported')
            continue
        elif directive == 'setenv':
            if values != ['CLIENT_CERT', '0']:
                raise InvalidConfig('Only setenv CLIENT_CERT 0 is supported')
        elif directive == 'remote-cert-tls':
            if values != ['server']:
                raise InvalidConfig('Server certificate validation must be enabled')
            continue
        elif directive == 'allow-compression':
            if values != ['no']:
                raise InvalidConfig('VPN compression is disabled')
            continue
        # No file paths, shell operators or escaped/newline arguments can reach
        # the regenerated native file through the remaining scalar options.
        if any(not re.fullmatch(r'[A-Za-z0-9_.:+,/@=-]+', item) for item in values):
            raise InvalidConfig(f'Unsupported argument characters for {directive}')
        output.append(' '.join([directive] + values))
    if block:
        raise InvalidConfig('Unterminated inline certificate/key block')
    if not endpoints or len(endpoints) > 32:
        raise InvalidConfig('One to 32 VPN remotes are required')
    if 'ca' not in blocks and not any(line.startswith('peer-fingerprint ') for line in output):
        raise InvalidConfig('An inline CA certificate or pinned peer fingerprint is required')
    output += ['client', 'dev tun', 'dev-type tun', 'remote-cert-tls server', 'route-nopull', 'route-noexec',
               'script-security 1', 'allow-compression no', 'auth-nocache', 'auth-retry nointeract']
    if needs_credentials:
        # Broker replaces this fixed token with its own root-owned auth file.
        output.append('auth-user-pass SLUICE_AUTH_FILE')
    warnings = ('Provider route/DNS directives replaced by Sluice policy routing.',) if managed else ()
    return ImportedVPN('openvpn', '\n'.join(output) + '\n', [], [], endpoints, needs_credentials, warnings)


def import_vpn(protocol, value):
    if protocol == 'wireguard':
        return import_wireguard(value)
    if protocol == 'openvpn':
        return import_openvpn(value)
    raise InvalidConfig('Protocol must be wireguard or openvpn')
