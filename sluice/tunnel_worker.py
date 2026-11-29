"""Single native tunnel lifecycle, run in a bounded systemd service instance.

Systemd supplies per-instance provider/metadata credentials. The worker needs
CAP_NET_ADMIN/CAP_NET_RAW, not access to the web app or arbitrary root files.
"""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time
import ipaddress
import queue
import socket

from .config import require_id
from .policy import interface_name, tunnel_network
from .store import write_json
from .system import Native, redact
from .vpn_import import import_vpn


def main(identifier):
    require_id(identifier)
    credentials = Path(os.environ['CREDENTIALS_DIRECTORY'])
    metadata = json.loads((credentials / 'metadata').read_text())
    private = json.loads((credentials / 'provider').read_text())
    if metadata['id'] != identifier or metadata['protocol'] not in ('wireguard', 'openvpn'):
        raise ValueError('Invalid tunnel instance credentials')
    # The service is already inside its own NetworkNamespacePath.
    interface = 'vpn0'
    imported = import_vpn(metadata['protocol'], private['source'])
    runtime = Path('/run') / ('sluice-vpn-' + identifier)
    native = Native()
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    child = None
    created = False
    log_lines = queue.Queue(maxsize=512)
    last_error = None
    pushed_dns = []
    try:
        if imported.protocol == 'wireguard':
            native.run(['ip', 'link', 'add', interface, 'type', 'wireguard'])
            created = True
            rows = [line for line in imported.native.splitlines() if not re.match(r'^(Address|Table|MTU|DNS)\s*=', line)]
            native_file = runtime / 'native.conf'
            native_file.write_text('\n'.join(rows) + '\n')
            native_file.chmod(0o600)
            native.run(['wg', 'setconf', interface, str(native_file)], private=True)
            for address in imported.addresses:
                native.run(['ip', 'address', 'add', address, 'dev', interface])
            mtu = re.search(r'^MTU\s*=\s*([0-9]+)$', imported.native, re.M)
            native.run(['ip', 'link', 'set', 'dev', interface, 'mtu', mtu[1] if mtu else '1420', 'up'])
            for key in native.run(['wg', 'show', interface, 'peers']).stdout.split():
                native.run(['wg', 'set', interface, 'peer', key, 'persistent-keepalive', '25'])
        else:
            # Native OpenVPN receives only the regenerated, validated config.
            config = imported.native.replace('dev tun\n', f'dev {interface}\n')
            if imported.needs_credentials:
                username, password = private.get('username', ''), private.get('password', '')
                if not username or not password or any(char in username + password for char in '\r\n\0'):
                    raise ValueError('OpenVPN service credentials are required')
                auth = runtime / 'auth'
                auth.write_text(username + '\n' + password + '\n')
                auth.chmod(0o600)
                config = config.replace('SLUICE_AUTH_FILE', str(auth))
            native_file = runtime / 'native.ovpn'
            native_file.write_text(config + '\nconnect-retry 2 120\nresolv-retry infinite\n')
            native_file.chmod(0o600)
            child = subprocess.Popen(['/usr/sbin/openvpn', '--config', str(native_file), '--management', str(runtime / 'control.sock'), 'unix', '--verb', '3'],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            def read_logs():
                for line in child.stdout:
                    try:
                        log_lines.put_nowait(line[:8192])
                    except queue.Full:
                        pass
            threading.Thread(target=read_logs, daemon=True).start()
        started_at = time.time()
        last_success = None
        next_endpoint_refresh = 0
        gateway = tunnel_network(metadata['slot'])[0]
        while not stop.wait(1):
            for _ in range(100):
                try:
                    line = log_lines.get_nowait()
                except queue.Empty:
                    break
                print(redact(line.rstrip()), flush=True)
                if 'AUTH_FAILED' in line:
                    last_error = 'Provider rejected OpenVPN service credentials (AUTH_FAILED)'
                for value in re.findall(r'dhcp-option DNS ([0-9.]+)', line):
                    try:
                        address = ipaddress.IPv4Address(value)
                        if not address.is_loopback and not address.is_unspecified and not address.is_multicast:
                            pushed_dns = sorted(set(pushed_dns + [str(address)]))[:8]
                    except ValueError:
                        pass
            if child and child.poll() is not None:
                raise RuntimeError(f'OpenVPN exited with status {child.returncode}')
            if time.time() >= next_endpoint_refresh:
                next_endpoint_refresh = time.time() + 30
                peer_keys = []
                if imported.protocol == 'wireguard':
                    peer_keys = re.findall(r'^PublicKey\s*=\s*(\S+)$', imported.native, re.M)
                for index, endpoint in enumerate(imported.endpoints):
                    host, port = endpoint.rsplit(':', 1)
                    host = host.strip('[]')
                    try:
                        destinations = socket.getaddrinfo(host, int(port), socket.AF_INET, socket.SOCK_DGRAM)
                        for entry in destinations[:8]:
                            address = entry[4][0]
                            native.run(['ip', '-4', 'route', 'replace', address + '/32', 'via', gateway, 'dev', 'wan0', 'onlink'])
                        if peer_keys and index < len(peer_keys) and destinations:
                            native.run(['wg', 'set', interface, 'peer', peer_keys[index], 'endpoint', destinations[0][4][0] + ':' + port])
                    except OSError:
                        pass
            connected = False
            last_handshake = None
            if (Path('/sys/class/net') / interface).exists():
                native.run(['ip', '-4', 'route', 'replace', 'default', 'dev', interface, 'metric', '10'], check=False)
                if imported.protocol == 'wireguard':
                    stamps = [int(row.split()[1]) for row in native.run(['wg', 'show', interface, 'latest-handshakes'], check=False).stdout.splitlines() if len(row.split()) == 2]
                    last_handshake = max(stamps, default=0) or None
                    connected = bool(last_handshake and time.time() - last_handshake < 180)
                    if connected:
                        last_success = last_handshake
                else:
                    try:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                            connection.settimeout(1)
                            connection.connect(str(runtime / 'control.sock'))
                            connection.recv(4096)
                            connection.sendall(b'state\n')
                            data = b''
                            while len(data) < 16384:
                                part = connection.recv(4096)
                                if not part:
                                    break
                                data += part
                                if b'\nEND' in data:
                                    break
                            connection.sendall(b'quit\n')
                            text = data.decode(errors='replace')
                            connected = ',CONNECTED,SUCCESS,' in text
                            if connected:
                                stamp = next((line.split(',')[0] for line in text.splitlines() if ',CONNECTED,SUCCESS,' in line), '')
                                if stamp.isdigit():
                                    last_success = int(stamp)
                    except OSError:
                        pass
            state = {'id': identifier, 'protocol': imported.protocol, 'interface': interface_name(metadata),
                     'namespace_interface': interface, 'started_at': started_at, 'observed_at': time.time(),
                     'connected': connected, 'last_success': last_success, 'last_handshake': last_handshake, 'dns': pushed_dns,
                     'error': None if connected else last_error}
            for direction in ('rx', 'tx'):
                try:
                    state[direction + '_bytes'] = int((Path('/sys/class/net') / interface / 'statistics' / (direction + '_bytes')).read_text())
                except OSError:
                    state[direction + '_bytes'] = None
            write_json(runtime / 'state.json', state)
    finally:
        if child and child.poll() is None:
            child.terminate()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill(); child.wait()
        if created:
            native.run(['ip', 'link', 'delete', 'dev', interface], check=False)


if __name__ == '__main__':
    main(sys.argv[1])
