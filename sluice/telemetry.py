"""Read real Linux state. Missing observations remain null, never invented."""
from pathlib import Path
import re
import shutil
import time

from . import topology as topology_module


def read_number(path):
    try:
        return int(Path(path).read_text().strip())
    except (OSError, ValueError):
        return None


def leases(path='/var/lib/sluice/dns/leases'):
    result = {}
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return result
    for line in lines:
        fields = line.split()
        if len(fields) < 4:
            continue
        try:
            expiry = int(fields[0])
        except ValueError:
            continue
        if expiry and expiry < time.time():
            continue
        result[fields[1].lower()] = {'mac': fields[1].lower(), 'ip': fields[2],
                                     'hostname': None if fields[3] == '*' else fields[3], 'lease_expires': expiry or None}
    return result


class Telemetry:
    def __init__(self, native):
        self.native = native
        self.previous_cpu = None
        self.previous_network = None

    def service(self, name):
        result = self.native.run(['systemctl', 'show', name, '--property=ActiveState,SubState,LoadState,ExecMainStatus'], check=False)
        fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        return {'state': fields.get('ActiveState'), 'detail': fields.get('SubState'),
                'loaded': fields.get('LoadState'), 'exit_status': fields.get('ExecMainStatus')}

    def clients(self, config):
        lan_interface = topology_module.current()['lan_interface']
        found = leases()
        for neighbor in self.native.json(['ip', '-j', 'neigh', 'show', 'dev', lan_interface]):
            if neighbor.get('lladdr'):
                record = found.setdefault(neighbor['lladdr'].lower(), {'mac': neighbor['lladdr'].lower(), 'hostname': None, 'lease_expires': None})
                record.setdefault('ip', neighbor['dst'])
        output = self.native.run(['iw', 'dev', lan_interface, 'station', 'dump'], check=False).stdout
        station = None
        for line in output.splitlines():
            match = re.match(r'Station ([0-9a-f:]+)', line)
            if match:
                station = found.setdefault(match[1], {'mac': match[1], 'ip': None, 'hostname': None, 'lease_expires': None})
                station.update(connected=True, connection_type='Wi-Fi')
                continue
            if station is None or ':' not in line:
                continue
            key, value = (part.strip() for part in line.split(':', 1))
            numeric = re.match(r'-?[0-9]+(?:\.[0-9]+)?', value)
            if key in ('rx bytes', 'tx bytes', 'rx packets', 'tx packets', 'tx failed') and numeric:
                station[key.replace(' ', '_')] = int(numeric[0])
            elif key in ('signal', 'tx bitrate', 'rx bitrate') and numeric:
                station[key.replace(' ', '_')] = float(numeric[0])
            elif key == 'inactive time' and numeric:
                station['last_seen'] = time.time() - int(numeric[0]) / 1000
            elif key == 'authorized':
                station['authorized'] = value == 'yes'
        policies = {item['mac']: item for item in config['clients']}
        for item in found.values():
            item.setdefault('connected', False)
            item.setdefault('connection_type', 'Wi-Fi' if item.get('connected') else None)
            item['friendly_name'] = policies.get(item['mac'], {}).get('name') or None
            item['routing_mode'] = policies.get(item['mac'], {}).get('mode', 'default')
        return sorted(found.values(), key=lambda item: (not item['connected'], item['ip'] or ''))

    def snapshot(self, config):
        now = time.monotonic()
        cpu = None
        try:
            fields = [int(item) for item in Path('/proc/stat').read_text().splitlines()[0].split()[1:]]
            # guest fields are already included in user/nice and must not double count.
            total, idle = sum(fields[:8]), fields[3] + fields[4]
            if self.previous_cpu:
                delta = total - self.previous_cpu[0]
                if delta > 0:
                    cpu = round(100 * (delta - idle + self.previous_cpu[1]) / delta, 1)
            self.previous_cpu = (total, idle)
        except (OSError, ValueError, IndexError):
            pass
        memory = {}
        for line in Path('/proc/meminfo').read_text().splitlines():
            key, value = line.split(':', 1)
            memory[key] = int(value.split()[0]) * 1024
        disk = shutil.disk_usage('/')
        temperatures = []
        for sensor in Path('/sys/class/hwmon').glob('hwmon*'):
            try:
                name = (sensor / 'name').read_text().strip()
                for path in sensor.glob('temp*_input'):
                    value = read_number(path)
                    if value is not None:
                        label_path = path.with_name(path.name.replace('_input', '_label'))
                        label = label_path.read_text().strip() if label_path.exists() else path.stem
                        temperatures.append({'sensor': name, 'label': label, 'celsius': value / 1000})
            except OSError:
                continue
        topology = topology_module.current()
        interfaces = {}
        for role, name in (('wan', topology['wan_interface']), ('lan', topology['lan_interface'])):
            base = Path('/sys/class/net') / name
            rx, tx = read_number(base / 'statistics/rx_bytes'), read_number(base / 'statistics/tx_bytes')
            interfaces[name] = {'role': role, 'rx_bytes': rx, 'tx_bytes': tx, 'rx_bytes_per_second': None, 'tx_bytes_per_second': None,
                                'rx_errors': read_number(base / 'statistics/rx_errors'), 'tx_errors': read_number(base / 'statistics/tx_errors')}
            if self.previous_network and rx is not None and tx is not None:
                elapsed = now - self.previous_network[0]
                old = self.previous_network[1].get(name, {})
                if elapsed > 0 and old.get('rx_bytes') is not None and rx >= old['rx_bytes'] and tx >= old['tx_bytes']:
                    interfaces[name]['rx_bytes_per_second'] = (rx - old['rx_bytes']) / elapsed
                    interfaces[name]['tx_bytes_per_second'] = (tx - old['tx_bytes']) / elapsed
        self.previous_network = (now, interfaces)
        addresses = self.native.json(['ip', '-j', 'address', 'show'])
        ipv4 = {item['ifname']: [address['local'] for address in item.get('addr_info', []) if address['family'] == 'inet'] for item in addresses}
        services = {name: self.service('sluice-' + name) for name in ('lan', 'firewall', 'ap', 'dhcp', 'dnsproxy', 'broker', 'web', 'tv-delivery')}
        return {'observed_at': time.time(), 'hostname': Path('/etc/hostname').read_text().strip(),
                'cpu_percent': cpu, 'memory_total': memory.get('MemTotal'), 'memory_available': memory.get('MemAvailable'),
                'disk_total': disk.total, 'disk_free': disk.free, 'uptime_seconds': float(Path('/proc/uptime').read_text().split()[0]),
                'temperatures': temperatures, 'interfaces': interfaces, 'addresses': ipv4,
                'services': services, 'clients': self.clients(config), 'client_ipv6': 'disabled'}
