"""Additional typed admin operations; input never becomes shell code."""
import base64
import copy
import ipaddress
import json
import secrets

import dns.message
import dns.rdatatype

from . import topology as topology_module
from .config import PROFILE_FIELDS, domain, require_id, utc_now, validate_config
from .netprobe import exit_probe
from .policy import PREFIX, interface_name, route_mark, sorted_rules
from .store import decrypt_backup, encrypt_backup, write_json
from .system import redact


class Operations:
    def __init__(self, broker, root):
        self.b = broker
        self.root = root

    def handlers(self, arguments):
        return {'tunnel.test': lambda: self.test_tunnel(arguments),
                'tunnel.logs': lambda: self.logs(arguments),
                'client.delete': lambda: self.delete_client(arguments),
                'profiles.import': lambda: self.import_profiles(arguments),
                'learning.apply': lambda: self.apply_learning(arguments),
                'diagnostics.get': self.diagnostics,
                'diagnostics.dns': lambda: self.lookup_dns(arguments),
                'diagnostics.route': lambda: self.lookup_route(arguments),
                'settings.save': lambda: self.settings(arguments),
                'backup.export': lambda: self.export_backup(arguments),
                'backup.inspect': lambda: self.inspect_backup(arguments),
                'backup.restore': lambda: self.restore_backup(arguments)}

    def test_tunnel(self, arguments):
        tunnel = self.b.tunnel_metadata(require_id(arguments.get('id')))
        if not tunnel['enabled']:
            raise ValueError('Start this tunnel before testing it')
        result = exit_probe(PREFIX | tunnel['slot'], interface_name(tunnel))
        with self.b.lock:
            if tunnel['id'] in self.b.health:
                self.b.health[tunnel['id']]['exit'] = result
        return dict(result, expected_country=tunnel['country'], country_matches=result['country'] == tunnel['country'])

    def logs(self, arguments):
        unit = self.b.unit(require_id(arguments.get('id')))
        return {'text': redact(self.b.native.run(['journalctl', '-u', unit, '-n', '100', '--no-pager', '-o', 'short-iso'], check=False).stdout)[-50000:]}

    def delete_client(self, arguments):
        identifier = require_id(arguments.get('id'))
        with self.b.lock:
            value = self.b.configuration()
            value['clients'] = [item for item in value['clients'] if item['id'] != identifier]
            return self.b.apply(value)

    def import_profiles(self, arguments):
        profiles = arguments.get('profiles')
        if not isinstance(profiles, list) or not 1 <= len(profiles) <= 128 or any(not isinstance(item, dict) for item in profiles):
            raise ValueError('Import one to 128 profile objects')
        with self.b.lock:
            candidate = self.b.configuration()
            for item in copy.deepcopy(profiles):
                item = {key: value for key, value in item.items() if key in PROFILE_FIELDS}
                # External profile exports do not carry local tunnel bindings.
                item.update(id=secrets.token_hex(8), enabled=False, tunnel_id=None, last_updated=utc_now())
                candidate['profiles'].append(item)
            return self.b.apply(candidate)

    def apply_learning(self, arguments):
        session = self.b.learning.get(require_id(arguments.get('session_id')))
        identifier = require_id(arguments.get('profile_id'))
        selected = arguments.get('domains')
        if not isinstance(selected, list) or not 1 <= len(selected) <= 512:
            raise ValueError('Select one to 512 observed domains')
        selected = [domain(name) for name in selected]
        if any(name not in session['domains'] for name in selected):
            raise ValueError('Only domains observed in this session may be selected')
        with self.b.lock:
            candidate = self.b.configuration()
            profile = next(item for item in candidate['profiles'] if item['id'] == identifier)
            profile['domains'] = sorted(set(profile['domains']) | set(selected))
            profile['last_updated'] = utc_now()
            if profile.get('validation_status') == 'provisional':
                profile['validation_status'] = 'observed'
            return self.b.apply(candidate)

    def diagnostics(self):
        n = self.b.native
        return {'rules': n.json(['ip', '-j', '-4', 'rule', 'show']),
                'main_routes': n.json(['ip', '-j', '-4', 'route', 'show', 'table', 'main']),
                'firewall': n.run(['nft', 'list', 'table', 'inet', 'sluice']).stdout,
                'services': self.b.telemetry.snapshot(self.b.configuration()).get('services'),
                'recent_logs': redact(n.run(['journalctl', '-u', 'sluice-broker', '-u', 'sluice-dnsproxy', '-n', '80', '--no-pager', '-o', 'short-iso'], check=False).stdout)[-50000:],
                'configuration_valid': bool(validate_config(self.b.configuration()))}

    def lookup_dns(self, arguments):
        name = domain(arguments.get('name'))
        kind = arguments.get('type', 'A')
        if kind not in ('A', 'AAAA', 'HTTPS', 'CNAME'):
            raise ValueError('Choose A, AAAA, HTTPS or CNAME')
        client = str(ipaddress.IPv4Address(arguments.get('client', topology_module.gateway(self.b.topology))))
        query = dns.message.make_query(name, kind)
        value = self.b.resolve_query({'client': client, 'wire': base64.b64encode(query.to_wire()).decode(), 'tcp': True})
        response = dns.message.from_wire(base64.b64decode(value['wire']))
        return {'response': response.to_text(), 'client': client}

    def lookup_route(self, arguments):
        address = str(ipaddress.IPv4Address(arguments.get('address')))
        client = str(ipaddress.IPv4Address(arguments.get('client', topology_module.gateway(self.b.topology))))
        if ipaddress.ip_address(client) not in topology_module.lan(self.b.topology):
            raise ValueError('Choose a LAN client address')
        config = self.b.configuration()
        rules = sorted_rules(config, self.b.lease_ips())
        cache = self.b.cache.snapshot()
        selected = None
        for rule in rules:
            if rule['source_ips'] and client not in rule['source_ips']:
                continue
            if rule['kind'] == 'client' or any(ipaddress.ip_address(address) in ipaddress.ip_network(net) for net in rule['cidrs'] if ipaddress.ip_network(net).version == 4) or any(item['client'] == client and item['address'] == address for item in cache.get(rule['id'], [])):
                selected = rule
                break
        mark = route_mark(selected, {item['id']: item for item in config['tunnels']}) if selected else 0
        route = self.b.native.run(['ip', '-j', '-4', 'route', 'get', address, 'mark', hex(mark)], check=False)
        return {'rule': selected, 'mark': hex(mark), 'route': json.loads(route.stdout) if route.returncode == 0 else [],
                'error': redact(route.stderr.strip()) if route.returncode else None,
                'note': 'Predicts a new IPv4 connection using current DNS leases. Established connections retain their conntrack mark.'}

    def settings(self, arguments):
        changes = arguments.get('settings')
        allowed = {'upstream_dns', 'management_networks', 'learning_retention_days', 'learning_max_seconds', 'local_services'}
        if not isinstance(changes, dict) or set(changes) - allowed:
            raise ValueError('Only DNS, management access, local services and learning retention settings can be changed here')
        with self.b.lock:
            candidate = self.b.configuration()
            candidate['settings'].update(changes)
            return self.b.apply(candidate)

    def export_backup(self, arguments):
        config = self.b.configuration()
        providers = {item['id']: json.loads((self.root / 'secrets' / (item['id'] + '.json')).read_text()) for item in config['tunnels']}
        value = {'backup_version': 1, 'format': 'sluice-backup-1', 'created_at': utc_now(), 'config': config, 'providers': providers}
        return {'data': base64.b64encode(encrypt_backup(value, arguments.get('password'))).decode(),
                'filename': 'sluice-backup.sgb', 'includes': 'Routing configuration and provider secrets; excludes Wi-Fi/admin credentials, learning history and firmware.'}

    def inspect_backup(self, arguments):
        from .backups import inspect_backup
        return inspect_backup(arguments)

    def restore_backup(self, arguments):
        """Restore onto a fresh installation only; tunnels return disabled.

        Merging into a live routing table would need per-object conflict rules and
        could silently re-route traffic, so it is deliberately unsupported.
        """
        from .backups import load_backup
        config, providers, created_at = load_backup(arguments)
        with self.b.lock:
            current = self.b.configuration()
            if current['tunnels'] or current['profiles'] or current['clients']:
                raise ValueError('Restore requires a fresh installation with no tunnels, profiles or device policies')
            candidate = copy.deepcopy(config)
            for tunnel in candidate['tunnels']:
                tunnel['enabled'] = False
            # Keep this installation's management reachability; never lock out the operator.
            candidate['settings']['management_networks'] = current['settings']['management_networks']
            candidate = validate_config(candidate, self.b.topology)
            written = []
            try:
                for tunnel in candidate['tunnels']:
                    path = self.root / 'secrets' / (tunnel['id'] + '.json')
                    write_json(path, providers[tunnel['id']])
                    written.append(path)
                    written.append(self.root / 'tunnel-meta' / (tunnel['id'] + '.json'))
                    self.b.sync_credentials(tunnel)
                result = self.b.apply(candidate)
            except Exception:
                for path in written:
                    path.unlink(missing_ok=True)
                raise
        return {'restored': True, 'created_at': created_at, 'tunnels': len(candidate['tunnels']),
                'profiles': len(candidate['profiles']), 'warnings': result.get('warnings', []),
                'note': 'Tunnels were restored disabled. Start each after review; assigned VPN traffic fails closed until then.'}
