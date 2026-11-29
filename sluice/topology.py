"""Validated host topology: interfaces, client LAN and management reachability.

Topology is written by the installer (``/etc/sluice/topology.json``) and is not
editable from the web interface: changing it requires regenerating networkd,
hostapd and dnsmasq configuration under an independent timed rollback.
All dependent addresses (gateway, DHCP bounds, firewall scopes) derive from it.
"""
import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import threading


PATH = Path(os.environ.get('SLUICE_TOPOLOGY', '/etc/sluice/topology.json'))
SCHEMA_VERSION = 1
INTERFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
PRIVATE = tuple(ipaddress.ip_network(item) for item in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
# Per-tunnel /30 transfer links are carved from this reserved link-local block.
TUNNEL_TRANSFER = ipaddress.ip_network('169.254.128.0/18')
RESERVED_PREFIXES = ('slv', 'slp', 'lo')
COUNTRY = re.compile(r'[A-Z]{2}')

# Illustrative defaults for tests and documentation only. The installer always
# writes an explicit file; production services refuse to start without one.
EXAMPLE = {
    'schema_version': SCHEMA_VERSION,
    'wan_interface': 'eth0',
    'lan_interface': 'wlan0',
    'lan_cidr': '192.168.50.0/24',
    'ssh_networks': ['192.168.0.0/24'],
    'management_networks': ['192.168.0.0/24'],
    'upstream_dns': ['192.168.0.1'],
    'management_port': 8443,
    'tv_delivery_port': 8088,
    'wifi_country': 'GB',
}


class InvalidTopology(ValueError):
    pass


def private_network(value, field):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except (ValueError, TypeError):
        raise InvalidTopology(f'Invalid {field}') from None
    if network.version != 4 or not any(network.subnet_of(item) for item in PRIVATE):
        raise InvalidTopology(f'{field} must be private IPv4 (RFC 1918) networks')
    return network


def interface(value, field):
    if not isinstance(value, str) or not INTERFACE.fullmatch(value) or value.startswith(RESERVED_PREFIXES):
        raise InvalidTopology(f'Invalid {field}; use a Linux interface name (max 15 characters, no reserved slv/slp/lo prefix)')
    return value


def port(value, field):
    if type(value) is not int or not 1 <= value <= 65535:
        raise InvalidTopology(f'{field} must be a TCP port from 1 to 65535')
    return value


def validate(value):
    if not isinstance(value, dict) or value.get('schema_version') != SCHEMA_VERSION:
        raise InvalidTopology('Unsupported topology schema')
    unknown = set(value) - set(EXAMPLE)
    if unknown:
        raise InvalidTopology('Unknown topology fields: ' + ', '.join(sorted(unknown)))
    result = {'schema_version': SCHEMA_VERSION}
    result['wan_interface'] = interface(value.get('wan_interface'), 'WAN interface')
    result['lan_interface'] = interface(value.get('lan_interface'), 'LAN interface')
    if result['wan_interface'] == result['lan_interface']:
        raise InvalidTopology('WAN and client LAN must be different interfaces')
    lan = private_network(value.get('lan_cidr'), 'client LAN')
    if not 16 <= lan.prefixlen <= 28:
        raise InvalidTopology('Client LAN prefix must be /16 to /28')
    result['lan_cidr'] = str(lan)
    for key, label in (('ssh_networks', 'SSH networks'), ('management_networks', 'management networks')):
        items = value.get(key)
        if not isinstance(items, list) or not 1 <= len(items) <= 16:
            raise InvalidTopology(f'One to sixteen {label} are required')
        networks = [private_network(item, label) for item in items]
        if any(network.overlaps(lan) for network in networks):
            raise InvalidTopology(f'{label} must not overlap the client LAN; TV clients never receive management access')
        result[key] = [str(network) for network in networks]
    upstream = value.get('upstream_dns')
    if not isinstance(upstream, list) or not 1 <= len(upstream) <= 8:
        raise InvalidTopology('One to eight upstream DNS resolvers are required')
    try:
        addresses = [ipaddress.ip_address(item) for item in upstream]
    except (ValueError, TypeError):
        raise InvalidTopology('Upstream DNS resolvers must be IP addresses') from None
    if any(address.is_loopback or address.is_unspecified or address.is_multicast or address in lan for address in addresses):
        raise InvalidTopology('Upstream DNS must not be loopback or inside the client LAN')
    result['upstream_dns'] = [str(address) for address in addresses]
    result['management_port'] = port(value.get('management_port'), 'Management port')
    result['tv_delivery_port'] = port(value.get('tv_delivery_port'), 'TV delivery port')
    reserved = {22, 53, 67, result['management_port']}
    if result['tv_delivery_port'] in reserved or result['management_port'] in (22, 53, 67):
        raise InvalidTopology('Management, TV delivery, SSH, DNS and DHCP ports must be distinct')
    country = value.get('wifi_country')
    if not isinstance(country, str) or not COUNTRY.fullmatch(country) or country == '00':
        raise InvalidTopology('Wi-Fi regulatory country must be a two-letter ISO code')
    result['wifi_country'] = country
    return result


def gateway(value):
    return str(next(ipaddress.ip_network(value['lan_cidr']).hosts()))


def lan(value):
    return ipaddress.ip_network(value['lan_cidr'])


def default_dhcp(value):
    hosts = list(ipaddress.ip_network(value['lan_cidr']).hosts()) if lan(value).prefixlen >= 22 else None
    if hosts is None:
        network = lan(value)
        first, last = network.network_address + 100, network.network_address + 200
        return str(first), str(last)
    usable = hosts[1:]
    if len(usable) > 200:
        return str(usable[98]), str(usable[198])
    return str(usable[len(usable) // 4]), str(usable[-1])


_lock = threading.Lock()
_current = None


def use(value):
    """Install a validated topology for this process (installer, tests)."""
    global _current
    validated = validate(value)
    with _lock:
        _current = validated
    return copy.deepcopy(validated)


def load(path=None):
    path = Path(path) if path else PATH
    try:
        return use(json.loads(path.read_text()))
    except FileNotFoundError:
        raise InvalidTopology(f'Topology file {path} is missing; run the installer preflight') from None
    except json.JSONDecodeError:
        raise InvalidTopology(f'Topology file {path} is not valid JSON') from None


def current():
    """Return the process topology, loading the installed file on first use."""
    with _lock:
        value = _current
    if value is None:
        if os.environ.get('SLUICE_EXAMPLE_TOPOLOGY') == '1':
            return use(EXAMPLE)
        return load()
    return copy.deepcopy(value)
