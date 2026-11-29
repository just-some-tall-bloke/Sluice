import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
"""Actual Linux-kernel policy tests in disposable, isolated network namespaces.

Synthetic veth links represent VPN paths. This does NOT test WireGuard/OpenVPN
provider handshakes or streaming access. The real WAN/firewall is never changed.
"""
import copy
import json
import os
import secrets
import subprocess
import sys
import time

from sluice.config import default_config, validate_config
from sluice.policy import compile_nft, route_commands, tunnel_network
from sluice.system import Native


def main():
    if os.geteuid() != 0:
        raise SystemExit('This isolated kernel integration test requires root')
    native = Native()
    before = native.json(['ip', '-j', '-4', 'route', 'show', 'table', 'main'])
    tag = secrets.token_hex(3)
    names = {role: f'sltest-{tag}-{role}' for role in ('r', 'c', 'w', 't1', 't2')}
    created, processes, results = [], [], []
    router = Native(['ip', 'netns', 'exec', names['r']])
    tid1, tid2 = '1111111111111111', '3333333333333333'
    pid1, pid2 = '2222222222222222', '4444444444444444'
    config = default_config()
    for slot, identifier, country in ((1, tid1, 'GB'), (2, tid2, 'ID')):
        config['tunnels'].append({'id': identifier, 'slot': slot, 'name': f'Synthetic veth {slot}', 'provider': 'kernel-test-only',
                                  'country': country, 'protocol': 'wireguard', 'enabled': False, 'dns': ['10.23.0.1']})
    for identifier, tunnel, country, ip in ((pid1, tid1, 'GB', '198.18.0.1/32'), (pid2, tid2, 'ID', '198.18.0.2/32')):
        config['profiles'].append({'id': identifier, 'name': 'Synthetic destination', 'country': country, 'enabled': True,
                                   'action': 'vpn', 'tunnel_id': tunnel, 'domains': [], 'cidrs': [ip], 'clients': [], 'priority': 100})
    config = validate_config(config)

    def check(name, actual, expected):
        result = {'name': name, 'passed': actual == expected, 'actual': actual, 'expected': expected}
        results.append(result)
        if not result['passed']:
            raise AssertionError(json.dumps(result))

    def client(address, source='192.168.50.2'):
        code = '''import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[2],0));s.settimeout(1.5)
try:
 s.sendto(b'synthetic-policy-test',(sys.argv[1],18888));print(s.recv(128).decode())
except OSError: print('BLOCKED')
'''
        return native.run(['ip', 'netns', 'exec', names['c'], 'python3', '-c', code, address, source]).stdout.strip()

    def apply(value, up=('slv1', 'slv2'), healthy=('slv1', 'slv2'), cache=None):
        router.reconcile_routes(route_commands(value, '10.88.2.2', up, healthy))
        router.apply_nft(compile_nft(value, cache=cache))

    try:
        for name in names.values():
            native.run(['ip', 'netns', 'add', name])
            created.append(name)
            native.run(['ip', '-n', name, 'link', 'set', 'lo', 'up'])
        links = [('c', 'wlan0', 'eth0', '192.168.50.1/24', '192.168.50.2/24'),
                 ('w', 'eth0', 'eth0', '10.88.2.1/30', '10.88.2.2/30'),
                 ('t1', 'slv1', 'eth0', tunnel_network(1)[0] + '/30', tunnel_network(1)[1] + '/30'),
                 ('t2', 'slv2', 'eth0', tunnel_network(2)[0] + '/30', tunnel_network(2)[1] + '/30')]
        for index, (role, rdev, peerdev, rip, pip) in enumerate(links):
            left, right = f'sl{tag}{index}a', f'sl{tag}{index}b'
            native.run(['ip', 'link', 'add', left, 'type', 'veth', 'peer', 'name', right])
            native.run(['ip', 'link', 'set', left, 'netns', names['r']])
            native.run(['ip', 'link', 'set', right, 'netns', names[role]])
            for namespace, old, new, address in ((names['r'], left, rdev, rip), (names[role], right, peerdev, pip)):
                native.run(['ip', '-n', namespace, 'link', 'set', old, 'name', new])
                native.run(['ip', '-n', namespace, 'addr', 'add', address, 'dev', new])
                native.run(['ip', '-n', namespace, 'link', 'set', new, 'up'])
        router.run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
        native.run(['ip', '-n', names['c'], 'addr', 'add', '192.168.50.3/24', 'dev', 'eth0'])
        native.run(['ip', '-n', names['c'], 'route', 'add', 'default', 'via', '192.168.50.1'])
        router.run(['ip', 'route', 'add', 'default', 'via', '10.88.2.2'])
        server = '''import selectors,socket,sys
selector=selectors.DefaultSelector()
for address in sys.argv[2:]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((address,18888));selector.register(s,selectors.EVENT_READ)
while True:
 for key,_ in selector.select():
  data,peer=key.fileobj.recvfrom(256);key.fileobj.sendto(sys.argv[1].encode(),peer)
'''
        for role, addresses in (('w', ['198.18.0.1', '198.18.0.2', '198.18.0.3']), ('t1', ['198.18.0.1']), ('t2', ['198.18.0.1', '198.18.0.2'])):
            for address in addresses:
                native.run(['ip', '-n', names[role], 'addr', 'add', address + '/32', 'dev', 'lo'])
            via = {'w': '10.88.2.1', 't1': tunnel_network(1)[0], 't2': tunnel_network(2)[0]}[role]
            native.run(['ip', '-n', names[role], 'route', 'add', 'default', 'via', via])
            process = subprocess.Popen(['ip', 'netns', 'exec', names[role], 'python3', '-u', '-c', server, role.upper(), *addresses], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            processes.append(process)
        # Baseline masquerade makes the synthetic WAN reachable before policies.
        router.run(['nft', '-f', '-'], input='table ip baseline {\n chain nat {\n type nat hook postrouting priority srcnat; policy accept;\n oifname "eth0" masquerade\n }\n}\n')
        time.sleep(0.3)
        check('synthetic WAN baseline', client('198.18.0.1'), 'W')
        router.run(['nft', 'delete', 'table', 'ip', 'baseline'])
        apply(config)
        check('country tunnel 1', client('198.18.0.1'), 'T1')
        check('country tunnel 2', client('198.18.0.2'), 'T2')
        check('unmatched traffic stays WAN', client('198.18.0.3'), 'W')
        # Keep one UDP connection alive while changing new-flow policy.
        persistent_code = '''import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('192.168.50.2',0));s.settimeout(1.5)
for line in sys.stdin:
 try: s.sendto(b'persistent',('198.18.0.1',18888));print(s.recv(128).decode(),flush=True)
 except OSError: print('BLOCKED',flush=True)
'''
        persistent = subprocess.Popen(['ip', 'netns', 'exec', names['c'], 'python3', '-u', '-c', persistent_code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        processes.append(persistent)
        persistent.stdin.write('send\n'); persistent.stdin.flush()
        check('established connection baseline', persistent.stdout.readline().strip(), 'T1')
        changed = copy.deepcopy(config)
        changed['profiles'][0].update(tunnel_id=tid2, country='ID')
        apply(changed)
        persistent.stdin.write('send\n'); persistent.stdin.flush()
        check('conntrack decision persists after rule change', persistent.stdout.readline().strip(), 'T1')
        check('new connection follows updated rule', client('198.18.0.1'), 'T2')
        persistent.stdin.close(); persistent.wait(3)
        apply(config)
        router.run(['ip', 'link', 'set', 'slv1', 'down'])
        apply(config, up=('slv2',), healthy=('slv2',))
        check('failed tunnel is fail-closed', client('198.18.0.1'), 'BLOCKED')
        check('other country tunnel unaffected', client('198.18.0.2'), 'T2')
        check('WAN unaffected by tunnel failure', client('198.18.0.3'), 'W')
        router.run(['ip', '-4', 'rule', 'del', 'priority', '10002'])
        check('firewall blocks leak even if policy rule disappears', client('198.18.0.1'), 'BLOCKED')
        opened = copy.deepcopy(config)
        opened['profiles'][0]['fail_open'] = True
        apply(opened, up=('slv2',), healthy=('slv2',))
        check('explicit fail-open uses WAN', client('198.18.0.1'), 'W')
        router.run(['ip', 'link', 'set', 'slv1', 'up'])
        domains = copy.deepcopy(config)
        domains['profiles'][0].update(cidrs=[], domains=['example.invalid'])
        cache = {pid1: [{'client': '192.168.50.2', 'address': '198.18.0.1', 'expires': time.time() + 3}]}
        apply(domains, cache=cache)
        check('DNS learned client/destination pair', client('198.18.0.1'), 'T1')
        check('DNS learning does not capture another client', client('198.18.0.1', '192.168.50.3'), 'W')
        time.sleep(3.3)
        check('expired DNS element is removed by kernel timeout', client('198.18.0.1'), 'W')
        from sluice.dns_policy import DestinationCache
        live_cache = DestinationCache(router)
        live_cache.learn(pid1, '192.168.50.2', '198.18.0.1', 2)
        check('broker destination insertion reaches nftables', client('198.18.0.1'), 'T1')
        time.sleep(1.1)
        live_cache.learn(pid1, '192.168.50.2', '198.18.0.1', 3)
        time.sleep(1.2)
        check('repeated DNS answer refreshes kernel timeout', client('198.18.0.1'), 'T1')
        time.sleep(2)
        check('refreshed destination eventually expires', client('198.18.0.1'), 'W')
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(3)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
        for name in reversed(created):
            native.run(['ip', 'netns', 'delete', name], check=False)
        after = native.json(['ip', '-j', '-4', 'route', 'show', 'table', 'main'])
        results.append({'name': 'real host main routing table unchanged', 'passed': before == after})
        print(json.dumps({'synthetic_kernel_tests': results, 'provider_tunnels_tested': False}, indent=2))
    if not all(item['passed'] for item in results):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
