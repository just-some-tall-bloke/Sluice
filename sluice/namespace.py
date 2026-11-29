"""Fixed namespace preparation, run by an immutable root systemd template.

This helper intentionally runs in the host mount namespace so systemd can open
the resulting /run/netns entry. The web/DNS services cannot invoke it directly.
"""
import ipaddress
import json
import os
from pathlib import Path
import socket
import sys

from .config import require_id
from .policy import interface_name, tunnel_network
from .system import Native
from .vpn_import import import_vpn


def name(identifier):
    return 'sl-' + require_id(identifier)


def main(action, identifier):
    require_id(identifier)
    if action not in ('prepare', 'delete'):
        raise ValueError('Unsupported namespace action')
    root = Path('/etc/sluice')
    metadata = json.loads((root / 'tunnel-meta' / (identifier + '.json')).read_text())
    if metadata['id'] != identifier or type(metadata.get('slot')) is not int or not 1 <= metadata['slot'] <= 1024:
        raise ValueError('Invalid namespace metadata')
    native = Native()
    namespace = name(identifier)
    host_interface = interface_name(metadata)
    namespace_path = Path('/run/netns') / namespace
    if action == 'delete':
        if namespace_path.exists():
            native.run(['ip', 'netns', 'delete', namespace])
        # Deleting the namespace's peer removes the host veth automatically.
        return
    if namespace_path.exists():
        if not (Path('/sys/class/net') / host_interface).exists():
            raise RuntimeError('Namespace exists without its expected host interface')
        return
    if (Path('/sys/class/net') / host_interface).exists():
        raise RuntimeError('Reserved tunnel interface already exists; refusing to adopt it')
    host_ip, peer_ip, subnet = tunnel_network(metadata['slot'])
    peer_name = f'slp{metadata["slot"]}'
    created = False
    try:
        native.run(['ip', 'netns', 'add', namespace])
        created = True
        native.run(['ip', 'link', 'add', host_interface, 'type', 'veth', 'peer', 'name', peer_name])
        native.run(['ip', 'link', 'set', peer_name, 'netns', namespace])
        native.run(['ip', '-n', namespace, 'link', 'set', peer_name, 'name', 'wan0'])
        native.run(['ip', 'address', 'add', host_ip + '/30', 'dev', host_interface])
        native.run(['ip', 'link', 'set', host_interface, 'addrgenmode', 'none'])
        native.run(['ip', '-6', 'address', 'flush', 'dev', host_interface])
        native.run(['ip', 'link', 'set', host_interface, 'up'])
        inside = Native(['ip', 'netns', 'exec', namespace])
        inside.run(['ip', 'link', 'set', 'lo', 'up'])
        inside.run(['ip', 'address', 'add', peer_ip + '/30', 'dev', 'wan0'])
        inside.run(['ip', 'link', 'set', 'wan0', 'addrgenmode', 'none'])
        inside.run(['ip', '-6', 'address', 'flush', 'dev', 'wan0'])
        inside.run(['ip', 'link', 'set', 'wan0', 'up'])
        inside.run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
        inside.run(['sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=2'])
        inside.run(['ip', 'route', 'replace', 'default', 'via', host_ip, 'dev', 'wan0', 'metric', '100'])
        inside.run(['nft', '-f', '-'], input='''table inet sluice_tunnel {
 chain input {
  type filter hook input priority filter; policy drop;
  iifname "lo" accept
  ct state established,related accept
  ip protocol icmp accept
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  meta nfproto ipv6 drop
  iifname "wan0" oifname "vpn0" accept
  iifname "vpn0" oifname "wan0" ct state established,related accept
 }
 chain nat {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "vpn0" masquerade
 }
}
''')
        private = json.loads((root / 'secrets' / (identifier + '.json')).read_text())
        imported = import_vpn(metadata['protocol'], private['source'])
        # Outer VPN endpoints and bootstrap DNS must retain their WAN path even
        # after vpn0 becomes the namespace default. Forwarded client traffic is
        # separately forbidden from taking wan0 by the namespace firewall.
        addresses = set()
        for line in Path('/etc/resolv.conf').read_text().splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[0] == 'nameserver':
                try:
                    if ipaddress.ip_address(fields[1]).version == 4:
                        addresses.add(fields[1])
                except ValueError:
                    pass
        for endpoint in imported.endpoints:
            host = endpoint.rsplit(':', 1)[0].strip('[]')
            for result in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM):
                addresses.add(result[4][0])
        for address in addresses:
            inside.run(['ip', '-4', 'route', 'replace', address + '/32', 'via', host_ip, 'dev', 'wan0', 'onlink'])
    except Exception:
        if created:
            native.run(['ip', 'netns', 'delete', namespace], check=False)
            native.run(['ip', 'link', 'delete', host_interface], check=False)
        raise


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
