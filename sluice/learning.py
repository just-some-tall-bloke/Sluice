"""Bounded, opt-in metadata learning. No packet payloads are captured."""
import copy
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time

from . import topology as topology_module
from .config import domain_matches, require_id
from .store import write_json


class Learning:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.sessions = {}
        self.process = None
        self.capture_error = None
        if self.path.exists():
            try:
                self.sessions = json.loads(self.path.read_text())
            except (ValueError, OSError):
                self.sessions = {}
        for session in self.sessions.values():
            if session.get('status') == 'active':
                session['status'] = 'interrupted'
        self.retention_days = 1

    def prune(self):
        now = time.time()
        with self.lock:
            for identifier, session in list(self.sessions.items()):
                if session['status'] == 'active' and now >= session['ends_at']:
                    session['status'] = 'completed'
                if session['status'] != 'active' and now - session['ends_at'] > self.retention_days * 86400:
                    del self.sessions[identifier]

    def active(self, client=None):
        self.prune()
        return [session for session in self.sessions.values() if session['status'] == 'active' and (client is None or session['client'] == client)]

    def save(self):
        with self.lock:
            self.prune()
            write_json(self.path, self.sessions)

    def start(self, client, duration, label=''):
        address = ipaddress.IPv4Address(client)
        topology = topology_module.current()
        lan = topology_module.lan(topology)
        if address not in lan or address in (lan.network_address, lan.broadcast_address, ipaddress.IPv4Address(topology_module.gateway(topology))):
            raise ValueError('Select a client IPv4 address from the LAN')
        if type(duration) is not int or not 30 <= duration <= 3600:
            raise ValueError('Learning duration must be 30–3600 seconds')
        if not isinstance(label, str) or len(label) > 100:
            raise ValueError('Invalid learning label')
        with self.lock:
            if self.active(str(address)) or len(self.active()) >= 8:
                raise ValueError('This client already has an active session or the capture limit is reached')
            identifier = secrets.token_hex(8)
            self.sessions[identifier] = {'id': identifier, 'client': str(address), 'label': label,
                                         'started_at': time.time(), 'ends_at': time.time() + duration,
                                         'status': 'active', 'domains': {}, 'connections': {}}
            self.save()
            return copy.deepcopy(self.sessions[identifier])

    def stop(self, identifier):
        require_id(identifier)
        with self.lock:
            session = self.sessions[identifier]
            session['status'] = 'stopped'
            session['ends_at'] = min(time.time(), session['ends_at'])
            self.save()

    def delete(self, identifier):
        require_id(identifier)
        with self.lock:
            self.sessions.pop(identifier, None)
            self.save()

    def query(self, client, name, addresses, profiles):
        with self.lock:
            for session in self.active(client):
                if name not in session['domains'] and len(session['domains']) >= 3000:
                    continue
                record = session['domains'].setdefault(name, {'domain': name, 'count': 0, 'first_seen': time.time(), 'last_seen': time.time(), 'addresses': [], 'profiles': []})
                record['count'] += 1
                record['last_seen'] = time.time()
                record['addresses'] = sorted(set(record['addresses']) | {item['address'] for item in addresses})[:100]
                record['profiles'] = sorted(set(record['profiles']) | set(profiles))

    def connection(self, client, destination, protocol, port):
        with self.lock:
            for session in self.active(client):
                key = f'{protocol}:{destination}:{port}'
                if key not in session['connections'] and len(session['connections']) >= 5000:
                    continue
                record = session['connections'].setdefault(key, {'address': destination, 'protocol': protocol,
                                                                  'port': port, 'count': 0, 'first_seen': time.time(), 'last_seen': time.time()})
                record['count'] += 1
                record['last_seen'] = time.time()

    def summaries(self):
        with self.lock:
            self.prune()
            return [dict((key, value) for key, value in session.items() if key not in ('domains', 'connections')) |
                    {'domain_count': len(session['domains']), 'destination_count': len(session['connections'])}
                    for session in sorted(self.sessions.values(), key=lambda item: -item['started_at'])]

    def get(self, identifier):
        require_id(identifier)
        with self.lock:
            self.prune()
            result = copy.deepcopy(self.sessions[identifier])
            result['capture_error'] = self.capture_error
            return result

    def run(self, shutdown):
        """One conntrack event reader, enabled only while a session is active."""
        while not shutdown.is_set():
            if not self.active():
                shutdown.wait(1)
                continue
            try:
                self.process = subprocess.Popen(['conntrack', '-E', '-e', 'NEW', '-o', 'timestamp,extended'],
                                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
                self.capture_error = None
                import selectors
                selector = selectors.DefaultSelector()
                selector.register(self.process.stdout, selectors.EVENT_READ)
                last_save = time.monotonic()
                while self.active() and not shutdown.is_set() and self.process.poll() is None:
                    for key, _ in selector.select(1):
                        line = key.fileobj.readline(8192)
                        if not line:
                            break
                        pairs = {}
                        for name, value in re.findall(r'\b(src|dst|sport|dport)=([0-9a-fA-F:.]+)', line):
                            pairs.setdefault(name, value)
                        if pairs.get('src') and pairs.get('dst') and self.active(pairs['src']):
                            protocol = 'tcp' if re.search(r'\btcp\b', line) else 'udp' if re.search(r'\budp\b', line) else 'icmp'
                            self.connection(pairs['src'], pairs['dst'], protocol, int(pairs.get('dport', '0')))
                    if time.monotonic() - last_save > 2:
                        self.save(); last_save = time.monotonic()
                selector.close()
                if self.process.poll() is not None and self.process.returncode:
                    self.capture_error = 'Conntrack event capture unavailable; DNS metadata may still be collected.'
            except OSError:
                self.capture_error = 'Conntrack executable is unavailable.'
            finally:
                if self.process and self.process.poll() is None:
                    self.process.terminate()
                    try:
                        self.process.wait(3)
                    except subprocess.TimeoutExpired:
                        self.process.kill(); self.process.wait()
                self.save()
            shutdown.wait(1)
