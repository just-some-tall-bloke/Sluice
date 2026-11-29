"""Typed local privilege boundary for Sluice networking and private state."""
import base64
import copy
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import socketserver
import struct
import threading
import time

import dns.edns
import dns.message
import dns.opcode
import dns.rcode

from . import topology as topology_module
from .config import (InvalidConfiguration, bounded_text, conflicts, default_config,
                     domain, require_id, utc_now, validate_config, allocate_slot)
from .dns_policy import DestinationCache, answer_addresses, matching_dns_rules
from .learning import Learning
from .netprobe import dns_exchange, exit_probe
from .policy import PREFIX, compile_nft, interface_name, route_commands, route_mark
from .rpc import MAX_MESSAGE
from .store import atomic_write, decrypt_backup, encrypt_backup, write_json
from .system import Native, NativeError, redact
from .telemetry import Telemetry, leases
from .vpn_import import import_vpn
from .operations import Operations


log = logging.getLogger('sluice.broker')
ROOT = Path('/etc/sluice')
STATE = Path('/var/lib/sluice')
RUNTIME = Path('/run/sluice')


class Broker:
    def __init__(self):
        self.topology = topology_module.current()
        self.native = Native()
        self.lock = threading.RLock()
        self.shutdown = threading.Event()
        self.config_path = ROOT / 'config.json'
        self.config = validate_config(json.loads(self.config_path.read_text()) if self.config_path.exists() else default_config())
        self.cache = DestinationCache(self.native, STATE / 'destinations.json')
        self.learning = Learning(STATE / 'learning.json')
        self.telemetry = Telemetry(self.native)
        self.status = {}
        self.health = {}
        self.errors = []
        self.wan_public = None
        self.last_public_check = 0
        self.last_route_signature = None
        self.last_leases = None
        self.revision = 0
        self.retry = {}
        self.operations = Operations(self, ROOT)
        import pwd
        self.web_uid = pwd.getpwnam('sluice-web').pw_uid
        self.dns_uid = pwd.getpwnam('sluice-dnsproxy').pw_uid
        self.apply(self.config)
        for tunnel in self.config['tunnels']:
            if tunnel['enabled']:
                self.sync_credentials(tunnel)
                self.prepare_namespace(tunnel['id'])

    def warning(self, message):
        with self.lock:
            item = {'timestamp': time.time(), 'message': redact(str(message))[:1000]}
            if not self.errors or self.errors[-1]['message'] != item['message']:
                self.errors.append(item)
                self.errors = self.errors[-100:]
                log.warning('%s', item['message'])

    def configuration(self):
        with self.lock:
            return copy.deepcopy(self.config)

    def lease_ips(self):
        return {mac: item['ip'] for mac, item in leases().items()}

    def gateway(self):
        routes = self.native.json(['ip', '-j', '-4', 'route', 'show', 'default'])
        for route in routes:
            if route.get('dev') == self.topology['wan_interface'] and route.get('gateway'):
                return route['gateway']
        # During a WAN outage fail-open tables keep only their unreachable route.
        return None

    def interfaces(self):
        up, healthy = [], []
        for tunnel in self.config['tunnels']:
            name = interface_name(tunnel)
            if (Path('/sys/class/net') / name).exists():
                up.append(name)
                if self.health.get(tunnel['id'], {}).get('connected'):
                    healthy.append(name)
        return up, healthy

    def apply(self, candidate):
        candidate = validate_config(candidate)
        with self.lock:
            old = self.config
            firewall_path = ROOT / 'firewall.nft'
            old_source = firewall_path.read_text() if firewall_path.exists() else None
            up, healthy = self.interfaces()
            self.native.reconcile_routes(route_commands(candidate, self.gateway(), up, healthy))
            active = {item['id'] for item in candidate['profiles'] if item['enabled']}
            snapshot = self.cache.snapshot()
            snapshot = {key: items for key, items in snapshot.items() if key in active}
            source = compile_nft(candidate, self.lease_ips(), snapshot)
            # nft validation/commit is atomic and scoped to our own table.
            self.native.apply_nft(source)
            try:
                atomic_write(ROOT / 'firewall.nft', source, 0o640)
                write_json(self.config_path, candidate)
            except Exception:
                self.native.apply_nft(compile_nft(old, self.lease_ips(), self.cache.snapshot()))
                if old_source is not None:
                    atomic_write(firewall_path, old_source, 0o640)
                write_json(self.config_path, old)
                raise
            self.config = candidate
            self.cache.prune(active)
            self.cache.save()
            self.learning.retention_days = candidate['settings']['learning_retention_days']
            self.revision += 1
            self.last_route_signature = None
            return {'revision': self.revision, 'warnings': conflicts(candidate) + self.cache.conflicts(candidate)}

    def tunnel_metadata(self, identifier):
        return next(item for item in self.config['tunnels'] if item['id'] == identifier)

    def unit(self, identifier):
        require_id(identifier)
        self.tunnel_metadata(identifier)
        return f'sluice-vpn@{identifier}.service'

    def sync_credentials(self, tunnel):
        write_json(ROOT / 'tunnel-meta' / (tunnel['id'] + '.json'), tunnel)

    def prepare_namespace(self, identifier):
        require_id(identifier)
        self.native.run(['systemctl', 'start', f'sluice-netns@{identifier}.service'], timeout=45)

    def import_tunnel(self, arguments):
        protocol, source = arguments.get('protocol'), arguments.get('source')
        imported = import_vpn(protocol, source)
        name = bounded_text(arguments.get('name'), 'tunnel name', 100, False)
        country = arguments.get('country', '').upper()
        provider = bounded_text(arguments.get('provider', ''), 'provider', 100)
        with self.lock:
            identifier = secrets.token_hex(8)
            slot = allocate_slot(self.config)
            tunnel = {'id': identifier, 'slot': slot, 'name': name, 'country': country, 'provider': provider,
                      'protocol': protocol, 'enabled': False, 'dns': imported.dns, 'addresses': imported.addresses,
                      'endpoints': imported.endpoints, 'created_at': utc_now()}
            username, password = arguments.get('username', ''), arguments.get('password', '')
            if imported.needs_credentials and (not username or not password):
                raise ValueError('OpenVPN service username and password are required')
            for item in (username, password):
                if not isinstance(item, str) or len(item) > 1024 or any(char in item for char in '\r\n\0'):
                    raise ValueError('Invalid OpenVPN service credentials')
            candidate = self.configuration()
            candidate['tunnels'].append(tunnel)
            candidate = validate_config(candidate)
            private_path = ROOT / 'secrets' / (identifier + '.json')
            write_json(private_path, {'protocol': protocol, 'source': source, 'username': username, 'password': password})
            self.sync_credentials(tunnel)
            try:
                result = self.apply(candidate)
            except Exception:
                private_path.unlink(missing_ok=True)
                (ROOT / 'tunnel-meta' / (identifier + '.json')).unlink(missing_ok=True)
                raise
            return {'tunnel': tunnel, 'warnings': list(imported.warnings) + result['warnings']}

    def tunnel_update(self, arguments):
        identifier = require_id(arguments.get('id'))
        with self.lock:
            candidate = self.configuration()
            tunnel = next(item for item in candidate['tunnels'] if item['id'] == identifier)
            for key in ('name', 'country', 'provider', 'dns'):
                if key in arguments:
                    tunnel[key] = arguments[key]
            candidate = validate_config(candidate)
            result = self.apply(candidate)
            self.sync_credentials(tunnel)
            return result

    def tunnel_credentials(self, arguments):
        identifier = require_id(arguments.get('id'))
        with self.lock:
            tunnel = self.tunnel_metadata(identifier)
            if tunnel['protocol'] != 'openvpn':
                raise ValueError('Service credentials apply only to OpenVPN')
            username, password = arguments.get('username'), arguments.get('password')
            for value in (username, password):
                if not isinstance(value, str) or not value or len(value) > 1024 or any(c in value for c in '\r\n\0'):
                    raise ValueError('Invalid OpenVPN service credentials')
            path = ROOT / 'secrets' / (identifier + '.json')
            private = json.loads(path.read_text())
            private.update(username=username, password=password)
            write_json(path, private)
            return {'id': identifier, 'updated': True, 'restart_required': tunnel['enabled']}

    def tunnel_action(self, arguments):
        identifier = require_id(arguments.get('id'))
        action = arguments.get('action')
        if action not in ('start', 'stop', 'restart', 'delete'):
            raise ValueError('Unsupported tunnel action')
        with self.lock:
            unit = self.unit(identifier)
            candidate = self.configuration()
            tunnel = next(item for item in candidate['tunnels'] if item['id'] == identifier)
            if action == 'delete':
                references = [item['name'] for item in candidate['profiles'] if item.get('tunnel_id') == identifier]
                references += [item.get('name') or item['mac'] for item in candidate['clients'] if item.get('tunnel_id') == identifier]
                if references:
                    raise ValueError('Reassign or remove referencing profiles/client policies before deleting this tunnel')
                self.native.run(['systemctl', 'disable', '--now', unit], check=False)
                candidate['tunnels'] = [item for item in candidate['tunnels'] if item['id'] != identifier]
                # Conntrack decisions can outlive a deleted tunnel. Never give
                # its old mark to another country while those flows may exist.
                candidate.setdefault('retired_slots', []).append(tunnel['slot'])
                self.apply(candidate)
                self.native.run(['systemctl', 'stop', f'sluice-netns@{identifier}.service'])
                (ROOT / 'secrets' / (identifier + '.json')).unlink(missing_ok=True)
                (ROOT / 'tunnel-meta' / (identifier + '.json')).unlink(missing_ok=True)
                self.health.pop(identifier, None)
                return {'deleted': identifier}
            tunnel['enabled'] = action != 'stop'
            self.apply(candidate)
            self.sync_credentials(tunnel)
            if action == 'stop':
                self.native.run(['systemctl', 'disable', '--now', unit])
            else:
                self.prepare_namespace(identifier)
                self.native.run(['systemctl', 'enable', unit])
                self.native.run(['systemctl', 'restart' if action == 'restart' else 'start', unit])
            return {'id': identifier, 'requested': action}

    def profile_save(self, arguments):
        profile = copy.deepcopy(arguments.get('profile'))
        if not isinstance(profile, dict):
            raise ValueError('Profile object required')
        profile.setdefault('id', secrets.token_hex(8))
        require_id(profile['id'])
        profile['last_updated'] = utc_now()
        with self.lock:
            candidate = self.configuration()
            existing = next((item for item in candidate['profiles'] if item['id'] == profile['id']), None)
            if existing:
                existing.update(profile)
            else:
                candidate['profiles'].append(profile)
            return self.apply(candidate)

    def profile_delete(self, arguments):
        identifier = require_id(arguments.get('id'))
        with self.lock:
            candidate = self.configuration()
            candidate['profiles'] = [item for item in candidate['profiles'] if item['id'] != identifier]
            return self.apply(candidate)

    def client_save(self, arguments):
        client = copy.deepcopy(arguments.get('client'))
        if not isinstance(client, dict):
            raise ValueError('Client policy object required')
        client.setdefault('id', secrets.token_hex(8))
        require_id(client['id'])
        with self.lock:
            candidate = self.configuration()
            existing = next((item for item in candidate['clients'] if item['id'] == client['id']), None)
            if existing:
                existing.update(client)
            else:
                candidate['clients'].append(client)
            return self.apply(candidate)

    def choose_dns(self, rule):
        if not rule or rule['action'] == 'direct' or rule.get('dns_policy') == 'wan':
            return self.config['settings']['upstream_dns'], 0, None
        if rule['action'] == 'block':
            raise PermissionError('DNS blocked by routing policy')
        tunnel = self.tunnel_metadata(rule['tunnel_id'])
        healthy = self.health.get(tunnel['id'], {}).get('connected', False)
        opened = rule.get('fail_open', False)
        if opened and not healthy:
            return self.config['settings']['upstream_dns'], 0, None
        resolvers = [address for address in tunnel['dns'] if ipaddress.ip_address(address).version == 4]
        if not resolvers:
            raise ValueError('Tunnel has no usable IPv4 DNS resolver')
        if not (Path('/sys/class/net') / interface_name(tunnel)).exists():
            raise ConnectionError('Assigned tunnel is unavailable; DNS fails closed')
        return resolvers, route_mark(rule, {tunnel['id']: tunnel}), interface_name(tunnel)

    def resolve_query(self, arguments):
        client = str(ipaddress.IPv4Address(arguments.get('client')))
        if ipaddress.ip_address(client) not in topology_module.lan(self.topology):
            raise ValueError('DNS client outside the configured LAN')
        wire = base64.b64decode(arguments.get('wire', ''), validate=True)
        if not 12 <= len(wire) <= 8192:
            raise ValueError('Invalid DNS request size')
        query = dns.message.from_wire(wire)
        if query.flags & 0x8000 or query.opcode() != dns.opcode.QUERY or len(query.question) != 1 or query.question[0].rdclass != 1 or query.had_tsig:
            raise ValueError('Only unsigned single-question IN queries are supported')
        # Do not forward client-subnet metadata to upstream resolvers.
        if query.edns >= 0:
            options = [item for item in query.options if item.otype != dns.edns.ECS]
            query.use_edns(edns=0, ednsflags=query.ednsflags, payload=min(query.payload, 1232), options=options)
        name = str(query.question[0].name).lower().rstrip('.')
        config = self.configuration()
        lease_ips = self.lease_ips()
        matches = matching_dns_rules(config, client, [name], lease_ips)
        selected = matches[0] if matches else None
        if selected and selected['action'] == 'block':
            response = dns.message.make_response(query)
            response.set_rcode(dns.rcode.REFUSED)
            self.learning.query(client, name, [], [selected['id']])
            return {'wire': base64.b64encode(response.to_wire()).decode()}
        response = None
        for pass_number in range(2):
            with self.lock:
                resolvers, mark, interface = self.choose_dns(selected)
            last_error = None
            for resolver in resolvers[:2]:
                try:
                    response = dns_exchange(query, resolver, mark, interface)
                    break
                except Exception as error:
                    last_error = error
            else:
                raise ConnectionError('Configured DNS path unavailable; no implicit WAN fallback') from last_error
            names, addresses = answer_addresses(response, query.question[0].name)
            matches = matching_dns_rules(config, client, names, lease_ips)
            chosen = matches[0] if matches else None
            if pass_number == 0 and chosen and (not selected or chosen['id'] != selected['id']):
                selected = chosen
                if selected['action'] == 'block':
                    response = dns.message.make_response(query)
                    response.set_rcode(dns.rcode.REFUSED)
                    addresses = []
                    break
                continue
            break
        with self.lock:
            for rule in matches:
                if rule['kind'] != 'profile':
                    continue
                for item in addresses:
                    if ipaddress.ip_address(item['address']).version == 4:
                        self.cache.learn(rule['id'], client, item['address'], item['ttl'])
            self.learning.query(client, name, addresses, [rule['id'] for rule in matches if rule['kind'] == 'profile'])
            if any(rule['kind'] == 'profile' for rule in matches):
                self.cache.save()
        maximum = 65535 if arguments.get('tcp') is True else min(query.payload or 512, 1232)
        packet = response.to_wire(max_size=maximum, prefer_truncation=True)
        return {'wire': base64.b64encode(packet).decode()}

    def tunnel_health(self, tunnel):
        identifier, interface = tunnel['id'], interface_name(tunnel)
        previous = self.health.get(identifier, {})
        result = {'id': identifier, 'interface': interface, 'routing_table': 20000 + tunnel['slot'],
                  'connected': False, 'state': 'disabled' if not tunnel['enabled'] else 'connecting',
                  'exit': previous.get('exit'), 'last_success': previous.get('last_success'),
                  'rx_bytes': None, 'tx_bytes': None, 'last_handshake': None, 'error': None}
        if not tunnel['enabled']:
            return result
        result['service'] = self.telemetry.service(self.unit(identifier))
        if not (Path('/sys/class/net') / interface).exists():
            result['state'] = 'failed' if result['service']['state'] == 'failed' else 'connecting'
            result['error'] = 'Tunnel interface unavailable'
            return result
        state_path = Path('/run') / ('sluice-vpn-' + identifier) / 'state.json'
        try:
            state = json.loads(state_path.read_text())
            if state.get('id') == identifier and time.time() - state.get('observed_at', 0) < 15:
                result['connected'] = state.get('connected') is True and result['service']['state'] == 'active'
                for key in ('last_handshake', 'last_success', 'rx_bytes', 'tx_bytes'):
                    result[key] = state.get(key)
                result['pushed_dns'] = state.get('dns', [])
                result['error'] = state.get('error')
                if not result['connected'] and time.time() - state.get('started_at', time.time()) > 90:
                    result['error'] = 'VPN handshake/connection has not completed; native retries continue'
        except (OSError, ValueError):
            result['error'] = 'Native tunnel state is not yet available'
        result['state'] = 'connected' if result['connected'] else 'connecting'
        return result

    def monitor(self):
        last_save = time.monotonic()
        while not self.shutdown.is_set():
            try:
                config = self.configuration()
                for tunnel in config['tunnels']:
                    health = self.tunnel_health(tunnel)
                    with self.lock:
                        self.health[tunnel['id']] = health
                    if health.get('connected') and not tunnel.get('dns') and health.get('pushed_dns'):
                        with self.lock:
                            candidate = self.configuration()
                            item = next(value for value in candidate['tunnels'] if value['id'] == tunnel['id'])
                            item['dns'] = health['pushed_dns']
                            self.apply(candidate)
                            self.sync_credentials(item)
                    if tunnel['enabled'] and health.get('service', {}).get('state') in ('inactive', 'failed'):
                        attempt = self.retry.setdefault(tunnel['id'], {'count': 0, 'after': 0})
                        if time.time() >= attempt['after']:
                            attempt['count'] += 1
                            attempt['after'] = time.time() + min(300, 2 ** min(attempt['count'], 8))
                            self.sync_credentials(tunnel)
                            self.prepare_namespace(tunnel['id'])
                            self.native.run(['systemctl', 'reset-failed', self.unit(tunnel['id'])], check=False)
                            self.native.run(['systemctl', 'start', self.unit(tunnel['id'])], timeout=10)
                    elif health.get('connected'):
                        self.retry.pop(tunnel['id'], None)
                with self.lock:
                    up, healthy = self.interfaces()
                    gateway = self.gateway()
                    lease_ips = self.lease_ips()
                    signature = (tuple(up), tuple(healthy), gateway, self.revision)
                    if signature != self.last_route_signature:
                        self.native.reconcile_routes(route_commands(self.config, gateway, up, healthy))
                        self.last_route_signature = signature
                    if lease_ips != self.last_leases:
                        # Recompile MAC-scoped rules after DHCP address changes and
                        # persist them so the boot-time firewall is current too.
                        source = compile_nft(self.config, lease_ips, self.cache.snapshot())
                        self.native.apply_nft(source)
                        atomic_write(ROOT / 'firewall.nft', source, 0o640)
                        # Flows a device opened before its scoped rule existed kept the
                        # default (direct) conntrack mark; drop them so they reclassify.
                        previous = self.last_leases or {}
                        scoped = {item['mac'] for item in self.config['clients'] if item['mode'] != 'default'}
                        scoped |= {mac for item in self.config['profiles'] if item['enabled'] for mac in item['clients']}
                        scoped |= {mac for item in self.config['settings']['local_services'] for mac in item['clients']}
                        for mac in sorted(scoped):
                            if mac in lease_ips and previous.get(mac) != lease_ips[mac]:
                                self.native.run(['conntrack', '-D', '-s', lease_ips[mac]], check=False)
                        self.last_leases = lease_ips
                    self.status = self.telemetry.snapshot(self.config)
                    self.status.update(tunnels=copy.deepcopy(self.health), wan_public=self.wan_public,
                                       capabilities={'safe_tunnel_delete': True},
                                       warnings=conflicts(self.config) + self.cache.conflicts(self.config), recent_errors=list(self.errors))
                if time.monotonic() - last_save > 10:
                    self.cache.save(); self.learning.save(); last_save = time.monotonic()
                # One probe per country per minute; the independent network
                # state observation still determines fail-open availability.
                for tunnel in config['tunnels']:
                    health = self.health.get(tunnel['id'], {})
                    previous = health.get('exit') or {}
                    if health.get('connected') and time.time() - previous.get('checked_at', 0) > 60:
                        try:
                            probe = exit_probe(PREFIX | tunnel['slot'], interface_name(tunnel))
                            with self.lock:
                                self.health[tunnel['id']]['exit'] = probe
                        except Exception:
                            with self.lock:
                                self.health[tunnel['id']]['error'] = 'Public exit probe unavailable; native tunnel state is reported separately'
                if time.time() - self.last_public_check > 600:
                    self.last_public_check = time.time()
                    try:
                        self.wan_public = exit_probe()
                    except Exception:
                        self.wan_public = None
            except Exception as error:
                self.warning(error)
            self.shutdown.wait(5)

    def dispatch(self, operation, arguments, uid):
        if uid == self.dns_uid:
            if operation != 'dns.resolve':
                raise PermissionError('DNS service is not permitted to perform this operation')
            return self.resolve_query(arguments)
        if uid not in (0, self.web_uid):
            raise PermissionError('Caller is not a Sluice service')
        handlers = {'config.get': self.configuration, 'status.get': lambda: copy.deepcopy(self.status),
                    'tunnel.import': lambda: self.import_tunnel(arguments), 'tunnel.update': lambda: self.tunnel_update(arguments),
                    'tunnel.credentials': lambda: self.tunnel_credentials(arguments),
                    'tunnel.action': lambda: self.tunnel_action(arguments), 'profile.save': lambda: self.profile_save(arguments),
                    'profile.delete': lambda: self.profile_delete(arguments), 'client.save': lambda: self.client_save(arguments),
                    'learning.list': lambda: self.learning.summaries(), 'learning.get': lambda: self.learning.get(arguments.get('id')),
                    'learning.start': lambda: self.learning.start(arguments.get('client'), min(int(arguments.get('duration', 120)), self.config['settings']['learning_max_seconds']), arguments.get('label', '')),
                    'learning.stop': lambda: self.learning.stop(arguments.get('id')), 'learning.delete': lambda: self.learning.delete(arguments.get('id'))}
        handlers.update(self.operations.handlers(arguments))
        if operation not in handlers:
            raise ValueError('Unsupported privileged operation')
        return handlers[operation]()


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        connection = self.request
        connection.settimeout(15)
        uid = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        if uid not in (0, self.server.broker.web_uid, self.server.broker.dns_uid):
            return
        maximum = 32768 if uid == self.server.broker.dns_uid else MAX_MESSAGE
        try:
            line = self.rfile.readline(maximum + 1)
            if len(line) > maximum:
                raise ValueError('Request exceeds the role size limit')
            value = json.loads(line)
            if not isinstance(value, dict) or not isinstance(value.get('arguments', {}), dict):
                raise ValueError('Typed request object required')
            result = self.server.broker.dispatch(value.get('operation'), value.get('arguments', {}), uid)
            response = {'ok': True, 'result': result}
        except (ValueError, KeyError, StopIteration, PermissionError, NativeError, ConnectionError) as error:
            message = str(error) if not isinstance(error, (KeyError, StopIteration)) else 'Requested object does not exist'
            response = {'ok': False, 'error': redact(message)[:1500]}
        except Exception:
            response = {'ok': False, 'error': 'Privileged operation failed; inspect service diagnostics'}
        try:
            self.wfile.write(json.dumps(response, separators=(',', ':')).encode() + b'\n')
        except (BrokenPipeError, ConnectionError):
            pass


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32
    slots = threading.BoundedSemaphore(40)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main():
    logging.basicConfig(level=logging.INFO)
    broker = Broker()
    socket_path = RUNTIME / 'broker.sock'
    socket_path.unlink(missing_ok=True)
    with Server(str(socket_path), Handler) as server:
        server.broker = broker
        os.chmod(socket_path, 0o660)
        import grp
        os.chown(socket_path, 0, grp.getgrnam('sluice-control').gr_gid)
        threading.Thread(target=broker.monitor, daemon=True).start()
        threading.Thread(target=broker.learning.run, args=(broker.shutdown,), daemon=True).start()
        def stop(*_):
            broker.shutdown.set()
            threading.Thread(target=server.shutdown, daemon=True).start()
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        log.info('Typed Sluice broker ready')
        notify = os.environ.get('NOTIFY_SOCKET')
        if notify:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as connection:
                connection.connect('\0' + notify[1:] if notify.startswith('@') else notify)
                connection.sendall(b'READY=1')
        server.serve_forever(poll_interval=0.5)
        broker.cache.save(); broker.learning.save()


if __name__ == '__main__':
    main()
