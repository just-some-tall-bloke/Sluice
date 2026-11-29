"""Versioned, strictly validated appliance configuration (no raw VPN secrets)."""
import copy
from datetime import datetime, timezone
import ipaddress
import re

from . import topology as topology_module


SCHEMA_VERSION = 1
ID = re.compile(r'^[0-9a-f]{16}$')


class InvalidConfiguration(ValueError):
    pass


TUNNEL_FIELDS = {'id', 'slot', 'name', 'country', 'provider', 'protocol', 'enabled', 'dns', 'addresses',
                 'endpoints', 'created_at', 'isolation'}
PROFILE_FIELDS = {'id', 'name', 'description', 'notes', 'country', 'enabled', 'action', 'tunnel_id', 'priority',
                  'fail_open', 'domains', 'cidrs', 'clients', 'dns_policy', 'validation_status', 'last_updated'}
CLIENT_FIELDS = {'id', 'mac', 'name', 'mode', 'priority', 'action', 'tunnel_id', 'fail_open'}
TOP_LEVEL = {'schema_version', 'tunnels', 'profiles', 'clients', 'retired_slots', 'settings'}
SETTINGS_FIELDS = {'upstream_dns', 'management_networks', 'learning_retention_days', 'learning_max_seconds',
                   'ssid', 'wifi_channel', 'wifi_width', 'dhcp_start', 'dhcp_end', 'client_ipv6', 'local_services'}


def closed_fields(item, allowed, label):
    unknown = set(item) - allowed
    if unknown:
        raise InvalidConfiguration(f'Unsupported {label} fields: ' + ', '.join(sorted(map(str, unknown)))[:200])


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def default_config(topology=None):
    topology = topology or topology_module.current()
    start, end = topology_module.default_dhcp(topology)
    return {'schema_version': SCHEMA_VERSION, 'tunnels': [], 'profiles': [], 'clients': [], 'retired_slots': [],
            'settings': {'upstream_dns': list(topology['upstream_dns']),
                         'management_networks': list(topology['management_networks']),
                         'learning_retention_days': 1, 'learning_max_seconds': 900,
                         'ssid': 'Sluice', 'wifi_channel': 36, 'wifi_width': 80,
                         'dhcp_start': start, 'dhcp_end': end,
                         'client_ipv6': 'disabled', 'local_services': []}}


def domain(value):
    if not isinstance(value, str):
        raise InvalidConfiguration('Domain must be text')
    value = value.strip().lower().rstrip('.')
    if value.startswith('*.'):
        value = value[2:]
    try:
        value = value.encode('idna').decode('ascii')
    except UnicodeError:
        raise InvalidConfiguration('Invalid international domain name') from None
    labels = value.split('.')
    if len(value) > 253 or len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        raise InvalidConfiguration('Use a domain or *.domain suffix, without URLs, ports or paths')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise InvalidConfiguration('Use IP/CIDR rules for addresses')


def domain_matches(name, suffix):
    name = name.lower().rstrip('.')
    return name == suffix or name.endswith('.' + suffix)


def require_id(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise InvalidConfiguration('Invalid object identifier')
    return value


def mac(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', value):
        raise InvalidConfiguration('Invalid MAC address')
    return value.lower()


def bounded_text(value, field, maximum=256, empty=True):
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value.strip()) or any(ord(c) < 32 and c not in '\n\t' for c in value):
        raise InvalidConfiguration(f'Invalid {field}')
    return value.strip()


def bool_field(item, key, default=False):
    value = item.get(key, default)
    if type(value) is not bool:
        raise InvalidConfiguration(f'{key} must be true or false')
    item[key] = value


def object_list(value, field, maximum):
    if not isinstance(value, list) or len(value) > maximum or any(not isinstance(item, dict) for item in value):
        raise InvalidConfiguration(f'Invalid {field} collection')
    identifiers = [require_id(item.get('id')) for item in value]
    if len(set(identifiers)) != len(identifiers):
        raise InvalidConfiguration(f'Duplicate identifiers in {field}')


def route_fields(item, tunnels, enabled):
    action = item.setdefault('action', 'vpn')
    if action not in ('vpn', 'direct', 'block'):
        raise InvalidConfiguration('Action must be vpn, direct or block')
    bool_field(item, 'fail_open')
    priority = item.setdefault('priority', 100)
    if type(priority) is not int or not 0 <= priority <= 10000:
        raise InvalidConfiguration('Priority must be an integer from 0 to 10000')
    tunnel_id = item.setdefault('tunnel_id', None)
    if tunnel_id is not None:
        require_id(tunnel_id)
        if tunnel_id not in tunnels:
            raise InvalidConfiguration('Assigned tunnel does not exist')
    if enabled and action == 'vpn' and tunnel_id not in tunnels:
        raise InvalidConfiguration('Assign a configured tunnel before enabling VPN routing')


def validate_config(value, topology=None):
    topology = topology or topology_module.current()
    LAN = topology_module.lan(topology)
    gateway = ipaddress.IPv4Address(topology_module.gateway(topology))
    if not isinstance(value, dict) or value.get('schema_version') != SCHEMA_VERSION:
        raise InvalidConfiguration('Unsupported configuration schema; migrate explicitly')
    result = copy.deepcopy(value)
    import json
    if len(json.dumps(result, ensure_ascii=True)) > 2 * 1024 * 1024:
        raise InvalidConfiguration('Configuration exceeds the 2 MiB appliance limit')
    closed_fields(result, TOP_LEVEL, 'configuration')
    for key, maximum in (('tunnels', 64), ('profiles', 128), ('clients', 256)):
        object_list(result.get(key), key, maximum)
    for key, allowed in (('tunnels', TUNNEL_FIELDS), ('profiles', PROFILE_FIELDS), ('clients', CLIENT_FIELDS)):
        for item in result[key]:
            closed_fields(item, allowed, key[:-1])
            for stamp in ('created_at', 'last_updated'):
                if stamp in item:
                    item[stamp] = bounded_text(item[stamp], stamp, 64)
    tunnels = {item['id']: item for item in result['tunnels']}
    slots = set()
    for tunnel in tunnels.values():
        slot = tunnel.get('slot')
        if type(slot) is not int or not 1 <= slot <= 1024 or slot in slots:
            raise InvalidConfiguration('Tunnel routing slots must be unique integers from 1 to 1024')
        slots.add(slot)
        tunnel.setdefault('isolation', 'namespace')
        if tunnel['isolation'] != 'namespace':
            raise InvalidConfiguration('VPN workers must use per-tunnel network namespaces')
        tunnel['name'] = bounded_text(tunnel.get('name'), 'tunnel name', 100, False)
        tunnel['provider'] = bounded_text(tunnel.get('provider', ''), 'provider', 100)
        for key in ('addresses', 'endpoints'):
            values = tunnel.setdefault(key, [])
            if not isinstance(values, list) or len(values) > 32 or any(not isinstance(v, str) or len(v) > 300 for v in values):
                raise InvalidConfiguration(f'Invalid tunnel {key}')
        if tunnel.get('protocol') not in ('wireguard', 'openvpn'):
            raise InvalidConfiguration('Unsupported VPN protocol')
        if not re.fullmatch(r'[A-Z]{2}', tunnel.get('country', '')):
            raise InvalidConfiguration('Tunnel country must be a two-letter ISO code')
        bool_field(tunnel, 'enabled')
        if not isinstance(tunnel.get('dns', []), list) or len(tunnel.get('dns', [])) > 8:
            raise InvalidConfiguration('Invalid tunnel DNS resolver list')
        try:
            tunnel['dns'] = [str(ipaddress.ip_address(address)) for address in tunnel.get('dns', [])]
        except ValueError:
            raise InvalidConfiguration('Tunnel DNS resolvers must be IP addresses') from None
    retired = result.setdefault('retired_slots', [])
    if not isinstance(retired, list) or len(retired) > 1024 or any(type(slot) is not int or not 1 <= slot <= 1024 for slot in retired) or len(set(retired)) != len(retired) or set(retired) & slots:
        raise InvalidConfiguration('Retired routing slots must be unique, valid and unassigned')
    clients = set()
    for client in result['clients']:
        client['mac'] = mac(client.get('mac'))
        if client['mac'] in clients:
            raise InvalidConfiguration('Duplicate client MAC policy')
        clients.add(client['mac'])
        client['name'] = bounded_text(client.get('name', ''), 'client name', 100)
        if client.get('mode', 'default') not in ('default', 'vpn', 'direct', 'block'):
            raise InvalidConfiguration('Invalid client routing mode')
        client.setdefault('mode', 'default')
        client.setdefault('priority', 1000)
        client['action'] = client['mode'] if client['mode'] != 'default' else 'direct'
        route_fields(client, tunnels, client['mode'] == 'vpn')
    for profile in result['profiles']:
        profile['name'] = bounded_text(profile.get('name'), 'profile name', 100, False)
        profile['description'] = bounded_text(profile.get('description', ''), 'description', 1000)
        profile['notes'] = bounded_text(profile.get('notes', ''), 'notes', 4000)
        profile.setdefault('country', '')
        if profile['country'] and not re.fullmatch(r'[A-Z]{2}', profile['country']):
            raise InvalidConfiguration('Profile country must be blank or a two-letter ISO code')
        bool_field(profile, 'enabled')
        route_fields(profile, tunnels, profile['enabled'])
        for key in ('domains', 'cidrs', 'clients'):
            if not isinstance(profile.get(key, []), list) or len(profile.get(key, [])) > 512:
                raise InvalidConfiguration(f'Invalid profile {key}')
        profile['domains'] = sorted(set(domain(item) for item in profile.get('domains', [])))
        try:
            profile['cidrs'] = sorted(set(str(ipaddress.ip_network(item, strict=False)) for item in profile.get('cidrs', [])))
        except ValueError:
            raise InvalidConfiguration('Invalid profile IP/CIDR') from None
        profile['clients'] = sorted(set(mac(item) for item in profile.get('clients', [])))
        if profile['enabled'] and not (profile['domains'] or profile['cidrs']):
            raise InvalidConfiguration('An enabled profile needs domains or IP/CIDR rules')
        profile.setdefault('dns_policy', 'tunnel')
        if profile['dns_policy'] not in ('tunnel', 'wan'):
            raise InvalidConfiguration('DNS policy must be tunnel or wan')
        if profile['enabled'] and profile['action'] == 'vpn':
            tunnel = tunnels[profile['tunnel_id']]
            if profile['country'] and profile['country'] != tunnel['country']:
                raise InvalidConfiguration('Profile and assigned tunnel countries differ')
            if profile['dns_policy'] == 'tunnel' and not any(ipaddress.ip_address(item).version == 4 for item in tunnel.get('dns', [])):
                raise InvalidConfiguration('VPN-specific DNS needs a configured tunnel resolver')
        profile.setdefault('validation_status', 'provisional')
        if profile['validation_status'] not in ('provisional', 'observed', 'verified'):
            raise InvalidConfiguration('Invalid profile validation status')
    settings = result.get('settings')
    if not isinstance(settings, dict):
        raise InvalidConfiguration('Settings object required')
    closed_fields(settings, SETTINGS_FIELDS, 'settings')
    services = settings.setdefault('local_services', [])
    object_list(services, 'local services', 32)
    for service in services:
        if set(service) != {'id', 'name', 'address', 'port', 'clients'}:
            raise InvalidConfiguration('Local services require an ID, name, host address, TCP port and selected devices')
        service['name'] = bounded_text(service['name'], 'local service name', 100, False)
        try:
            address = ipaddress.IPv4Address(service['address'])
            private = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
            if address in LAN or not any(address in ipaddress.ip_network(net) for net in private):
                raise ValueError
            service['address'] = str(address)
        except (ValueError, TypeError):
            raise InvalidConfiguration('Local services need one private IPv4 host outside the TV subnet') from None
        if type(service['port']) is not int or not 1 <= service['port'] <= 65535:
            raise InvalidConfiguration('Local service TCP port must be 1–65535')
        if not isinstance(service['clients'], list) or not 1 <= len(service['clients']) <= 64:
            raise InvalidConfiguration('Select one to 64 device MACs for a local service')
        service['clients'] = sorted(set(mac(item) for item in service['clients']))
    try:
        upstream = settings.get('upstream_dns', [])
        if not isinstance(upstream, list) or not 1 <= len(upstream) <= 8:
            raise InvalidConfiguration('One to eight upstream DNS resolvers required')
        settings['upstream_dns'] = [str(ipaddress.ip_address(item)) for item in upstream]
        if any(ipaddress.ip_address(item).is_loopback or ipaddress.ip_address(item) in LAN for item in settings['upstream_dns']):
            raise InvalidConfiguration('Upstream resolvers must not point back to the Sluice DNS listener or client LAN')
        management = settings.get('management_networks', [])
        if not isinstance(management, list) or len(management) > 16:
            raise InvalidConfiguration('Up to sixteen management networks are supported')
        normalised = []
        for item in management:
            network = ipaddress.ip_network(item, strict=False)
            local = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
            if network.version != 4 or not any(network.subnet_of(ipaddress.ip_network(candidate)) for candidate in local):
                raise InvalidConfiguration('Management access is limited to explicit private IPv4 networks')
            if network.overlaps(LAN):
                raise InvalidConfiguration('Management networks must not include the client LAN')
            normalised.append(str(network))
        settings['management_networks'] = normalised
    except (ValueError, TypeError) as error:
        if isinstance(error, InvalidConfiguration):
            raise
        raise InvalidConfiguration('Invalid resolver or management network') from None
    if not settings.get('management_networks'):
        raise InvalidConfiguration('At least one permitted management network is required')
    ssid = settings.get('ssid')
    if not isinstance(ssid, str) or not 1 <= len(ssid.encode('utf-8')) <= 32 or any(ord(char) < 32 for char in ssid):
        raise InvalidConfiguration('SSID must contain 1–32 UTF-8 bytes without control characters')
    channel, width = settings.get('wifi_channel'), settings.get('wifi_width')
    if type(channel) is not int or channel not in (1, 6, 11, 36, 40, 44, 48):
        raise InvalidConfiguration('Use a verified non-DFS channel: 1, 6, 11, 36, 40, 44 or 48')
    if type(width) is not int or width not in ((20,) if channel <= 14 else (20, 40, 80)):
        raise InvalidConfiguration('Invalid width for the selected Wi-Fi channel')
    try:
        start = ipaddress.IPv4Address(settings.get('dhcp_start'))
        end = ipaddress.IPv4Address(settings.get('dhcp_end'))
        if start not in LAN or end not in LAN or int(start) > int(end) or int(start) <= int(gateway) or end == LAN.broadcast_address:
            raise InvalidConfiguration('DHCP range must stay inside usable client addresses')
    except (ValueError, TypeError):
        raise InvalidConfiguration('Invalid DHCP range') from None
    for key, low, high in (('learning_retention_days', 1, 30), ('learning_max_seconds', 30, 3600)):
        number = settings.get(key)
        if type(number) is not int or not low <= number <= high:
            raise InvalidConfiguration(f'Invalid {key}')
    if settings.get('client_ipv6') != 'disabled':
        raise InvalidConfiguration('Selective client IPv6 routing is not enabled in this schema')
    return result


def allocate_slot(config):
    used = {item['slot'] for item in config['tunnels']} | set(config.get('retired_slots', []))
    for slot in range(1, 1025):
        if slot not in used:
            return slot
    raise InvalidConfiguration('Routing slots exhausted; retired slots require supervised reclamation after conntrack expiry')


def conflicts(config):
    warnings = []
    enabled = [item for item in config['profiles'] if item['enabled']]
    for index, left in enumerate(enabled):
        for right in enabled[index + 1:]:
            if left['clients'] and right['clients'] and not set(left['clients']) & set(right['clients']):
                continue
            domains_overlap = any(domain_matches(a, b) or domain_matches(b, a) for a in left['domains'] for b in right['domains'])
            cidrs_overlap = any(ipaddress.ip_network(a).version == ipaddress.ip_network(b).version and ipaddress.ip_network(a).overlaps(ipaddress.ip_network(b)) for a in left['cidrs'] for b in right['cidrs'])
            if domains_overlap or cidrs_overlap:
                warnings.append({'kind': 'overlap', 'profiles': [left['id'], right['id']],
                                 'message': 'Rules overlap; higher priority wins, then stable identifier order.'})
    for item in enabled:
        if any(any(token in suffix for token in ('akamai', 'cloudfront', 'fastly', 'cloudflare')) for suffix in item['domains']):
            warnings.append({'kind': 'shared-cdn', 'profiles': [item['id']], 'message': 'CDN hosts may share IPs with unrelated services. Prefer exact observed hosts over broad suffixes.'})
        if any(ipaddress.ip_network(network).version == 6 for network in item['cidrs']):
            warnings.append({'kind': 'ipv6-disabled', 'profiles': [item['id']], 'message': 'IPv6 ranges are retained but client IPv6 is blocked.'})
    return warnings
