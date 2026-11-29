"""DNS answer interpretation and client-specific, TTL-aware destination leases."""
import ipaddress
import json
import math
from pathlib import Path
import threading
import time

import dns.rdatatype

from . import topology as topology_module
from .config import domain_matches
from .policy import sorted_rules
from .system import NativeError


def answer_addresses(response, query_name):
    """Follow relevant aliases only; unrelated glue cannot populate route sets."""
    initial = str(query_name).lower().rstrip('.')
    paths = {initial: 86400}
    for _ in range(16):
        changed = False
        for rrset in response.answer:
            owner = str(rrset.name).lower().rstrip('.')
            if owner not in paths:
                continue
            for record in rrset:
                target = None
                if rrset.rdtype == dns.rdatatype.CNAME:
                    target = str(record.target).lower().rstrip('.')
                elif rrset.rdtype in (dns.rdatatype.SVCB, dns.rdatatype.HTTPS) and record.priority == 0:
                    target = str(record.target).lower().rstrip('.')
                if target and target != owner:
                    ttl = min(paths[owner], int(rrset.ttl))
                    if target not in paths or ttl < paths[target]:
                        paths[target] = ttl
                        changed = True
        if not changed:
            break
    records = {}
    for rrset in response.answer:
        owner = str(rrset.name).lower().rstrip('.')
        if owner not in paths:
            continue
        ttl = min(paths[owner], int(rrset.ttl), 86400)
        for record in rrset:
            addresses = []
            if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                addresses = [record.address]
            elif rrset.rdtype in (dns.rdatatype.SVCB, dns.rdatatype.HTTPS):
                # HTTPS/SVCB hints can be used without a subsequent A query.
                for key in (4, 6):
                    hints = record.params.get(key)
                    addresses.extend(getattr(hints, 'addresses', ()))
            for value in addresses:
                address = ipaddress.ip_address(value)
                if address.is_unspecified or address.is_multicast or address.is_loopback:
                    continue
                text = str(address)
                records[text] = min(records.get(text, ttl), ttl)
    return paths, [{'address': address, 'ttl': ttl} for address, ttl in records.items()]


def matching_dns_rules(config, client, names, lease_ips):
    matches = []
    for rule in sorted_rules(config, lease_ips):
        if rule['source_ips'] is not None and client not in rule['source_ips']:
            continue
        if rule['kind'] == 'client' or any(domain_matches(name, suffix) for name in names for suffix in rule['domains']):
            matches.append(rule)
    return matches


class DestinationCache:
    """Operational policy state only; query history is reserved for learning mode.

    TTL zero receives a one-second classification grace, so an immediate first
    connection can be marked; established conntrack decisions survive expiry.
    """
    def __init__(self, native=None, path=None):
        self.native = native
        self.path = Path(path) if path else None
        self.lock = threading.RLock()
        self.entries = {}
        if self.path and self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                self.entries = data if isinstance(data, dict) else {}
            except (ValueError, OSError):
                self.entries = {}
        self.prune()

    def prune(self, active_ids=None, now=None):
        now = time.time() if now is None else now
        lan = topology_module.lan(topology_module.current())
        with self.lock:
            clean = {}
            for identifier, entries in self.entries.items():
                if active_ids is not None and identifier not in active_ids:
                    continue
                kept = []
                if not isinstance(entries, list):
                    continue
                for item in entries:
                    try:
                        client = ipaddress.IPv4Address(item['client'])
                        address = ipaddress.IPv4Address(item['address'])
                        expiry = float(item['expires'])
                        if client in lan and now < expiry <= now + 86401:
                            kept.append({'client': str(client), 'address': str(address), 'expires': expiry})
                    except (ValueError, TypeError, KeyError):
                        continue
                if kept:
                    clean[identifier] = kept[:65536]
            self.entries = clean

    def snapshot(self):
        with self.lock:
            self.prune()
            return json.loads(json.dumps(self.entries))

    def save(self):
        if not self.path:
            return
        with self.lock:
            self.prune()
            from .store import write_json
            write_json(self.path, self.entries)

    def learn(self, profile_id, client, address, ttl):
        from .config import require_id
        require_id(profile_id)
        client = ipaddress.IPv4Address(client)
        address = ipaddress.IPv4Address(address)
        if client not in topology_module.lan(topology_module.current()):
            raise ValueError('DNS policy client is outside the LAN')
        duration = max(1, min(int(ttl), 86400))
        identifier = f'dns_{profile_id}'
        element = f'{client} . {address}'
        with self.lock:
            self.prune()
            total = sum(len(items) for items in self.entries.values())
            already = any(item['client'] == str(client) and item['address'] == str(address) for item in self.entries.get(profile_id, []))
            if total >= 32768 and not already:
                raise NativeError('Destination cache capacity reached; DNS answer withheld for routing safety')
            if self.native:
                # Refreshing an existing element must refresh its timeout too.
                # Delete+add is one atomic transaction; retry an expiry race.
                for attempt in range(3):
                    present = self.native.run(['nft', 'get', 'element', 'inet', 'sluice', identifier,
                                               '{', str(client), '.', str(address), '}'], check=False).returncode == 0
                    transaction = (f'delete element inet sluice {identifier} {{ {element} }}\n' if present else '')
                    transaction += f'add element inet sluice {identifier} {{ {element} timeout {duration}s }}\n'
                    try:
                        self.native.run(['nft', '--file', '-'], input=transaction)
                        break
                    except NativeError:
                        if attempt == 2:
                            raise
            items = self.entries.setdefault(profile_id, [])
            items[:] = [item for item in items if (item['client'], item['address']) != (str(client), str(address)) and item['expires'] > time.time()]
            items.append({'client': str(client), 'address': str(address), 'expires': time.time() + duration})
            if len(items) > 65536:
                del items[:len(items) - 65536]

    def conflicts(self, config):
        profiles = {item['id']: item for item in config['profiles'] if item['enabled']}
        destinations = {}
        for identifier, entries in self.snapshot().items():
            if identifier not in profiles:
                continue
            for item in entries:
                destinations.setdefault((item['client'], item['address']), set()).add(identifier)
        result = []
        for (client, address), identifiers in destinations.items():
            routes = {(profiles[item]['action'], profiles[item]['tunnel_id']) for item in identifiers}
            if len(routes) > 1:
                result.append({'kind': 'shared-destination', 'client': client, 'address': address,
                               'profiles': sorted(identifiers), 'message': 'Shared IP cannot distinguish these services; configured priority decides.'})
        return result[:200]
