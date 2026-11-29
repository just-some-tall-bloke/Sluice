"""Deterministic nftables and policy-route compiler; never invokes a shell."""
import ipaddress
import time

from . import topology as topology_module
from .config import validate_config


PREFIX = 0x53000000
MASK = 0xff000000
DIRECT = PREFIX | 0xfffe
BLOCK = PREFIX | 0xffff


def route_mark(rule, tunnels):
    if rule['action'] == 'direct':
        return DIRECT
    if rule['action'] == 'block':
        return BLOCK
    slot = tunnels[rule['tunnel_id']]['slot']
    return PREFIX | slot | (0x10000 if rule.get('fail_open') else 0)


def interface_name(tunnel):
    return f'slv{tunnel["slot"]}'


def tunnel_network(slot):
    # Reserved link-local /30s, independent of provider-assigned tunnel ranges.
    network = ipaddress.IPv4Network((int(ipaddress.IPv4Address('169.254.128.0')) + (slot - 1) * 4, 30))
    return str(network.network_address + 1), str(network.network_address + 2), str(network)


def routing_table(tunnel, fail_open=False):
    return (30000 if fail_open else 20000) + tunnel['slot']


def sorted_rules(config, lease_ips):
    rules = []
    for profile in config['profiles']:
        if not profile['enabled']:
            continue
        item = dict(profile, kind='profile')
        item['source_ips'] = [lease_ips[mac] for mac in item['clients'] if mac in lease_ips] if item['clients'] else None
        if item['source_ips'] == []:
            continue
        rules.append(item)
    for client in config['clients']:
        if client['mode'] != 'default' and client['mac'] in lease_ips:
            rules.append(dict(client, kind='client', source_ips=[lease_ips[client['mac']]]))
    return sorted(rules, key=lambda item: (-item['priority'], item['id']))


def compile_nft(config, lease_ips=None, cache=None, now=None, dns_port=53, topology=None):
    topology = topology or topology_module.current()
    config = validate_config(config, topology)
    wan, lan_if = topology['wan_interface'], topology['lan_interface']
    lan = str(topology_module.lan(topology))
    gateway = topology_module.gateway(topology)
    admin_port, tv_port = topology['management_port'], topology['tv_delivery_port']
    lease_ips = lease_ips or {}
    # Never concatenate unvalidated runtime strings into nft syntax.
    lease_ips = {mac: str(ipaddress.IPv4Address(value)) for mac, value in lease_ips.items() if ipaddress.IPv4Address(value) in topology_module.lan(topology)}
    now = time.time() if now is None else now
    tunnels = {item['id']: item for item in config['tunnels']}
    vpn_interfaces = [interface_name(item) for item in config['tunnels']]
    vpn_peers = [tunnel_network(item['slot'])[1] for item in config['tunnels']]
    vpn_quoted = '{ ' + ', '.join(f'"{name}"' for name in vpn_interfaces) + ' }'
    peer_quoted = '{ ' + ', '.join(vpn_peers) + ' }'
    local = []
    for service in config['settings']['local_services']:
        for mac in service['clients']:
            if mac in lease_ips:
                local.append(f'ether saddr {mac} ip saddr {lease_ips[mac]} ip daddr {service["address"]} tcp dport {service["port"]}')
    lines = ['table inet sluice {']
    for profile in config['profiles']:
        if not profile['enabled']:
            continue
        elements = []
        for item in (cache or {}).get(profile['id'], []):
            remaining = int(item['expires'] - now)
            if remaining > 0:
                client = ipaddress.IPv4Address(item['client'])
                address = ipaddress.IPv4Address(item['address'])
                if client in topology_module.lan(topology):
                    elements.append(f'{client} . {address} timeout {min(remaining, 86400)}s')
        body = (' elements = { ' + ', '.join(elements) + ' };') if elements else ''
        lines.append(f' set dns_{profile["id"]} {{ type ipv4_addr . ipv4_addr; flags timeout; timeout 1h; size 65536;{body} }}')
    lines += [' chain classify {', '  type filter hook prerouting priority mangle; policy accept;',
              f'  iifname != "{lan_if}" return', '  meta nfproto != ipv4 return',
              f'  ct mark & 0x{MASK:x} == 0x{PREFIX:x} meta mark set ct mark return']
    for rule in sorted_rules(config, lease_ips):
        action = f'meta mark set 0x{route_mark(rule, tunnels):x} ct mark set meta mark return'
        source = ('ip saddr { ' + ', '.join(rule['source_ips']) + ' } ') if rule['source_ips'] else ''
        if rule['kind'] == 'client':
            lines.append('  ' + source + action)
        else:
            if rule['domains']:
                lines.append(f'  {source}ip saddr . ip daddr @dns_{rule["id"]} {action}')
            networks = [network for network in rule['cidrs'] if ipaddress.ip_network(network).version == 4]
            if networks:
                lines.append('  ' + source + 'ip daddr { ' + ', '.join(networks) + ' } ' + action)
    lines += [f'  meta mark set 0x{DIRECT:x} ct mark set meta mark', ' }',
              ' chain local_services {', '  type filter hook prerouting priority -149; policy accept;',
              f'  iifname != "{lan_if}" return', '  meta nfproto != ipv4 return',
              f'  ct mark 0x{BLOCK:x} return']
    for match in local:
        lines.append(f'  {match} meta mark set 0x{DIRECT:x} ct mark set meta mark return')
    lines += [' }',
              ' chain input {', '  type filter hook input priority filter - 5; policy accept;']
    # SSH reachability is fixed by the installer topology, never by web settings,
    # so a management change cannot lock the operator out of the host.
    for network in topology['ssh_networks']:
        lines.append(f'  iifname "{wan}" ip saddr {ipaddress.ip_network(network)} tcp dport 22 accept')
    for network in config['settings']['management_networks']:
        lines.append(f'  iifname "{wan}" ip saddr {ipaddress.ip_network(network, strict=False)} tcp dport {admin_port} accept')
    lines += [f'  iifname "{wan}" ip6 saddr fe80::/10 tcp dport 22 accept',
              f'  iifname "{wan}" tcp dport {{ 22, {admin_port} }} drop']
    if vpn_interfaces:
        lines += [f'  iifname {vpn_quoted} ct state established,related accept',
                  f'  iifname {vpn_quoted} ip protocol icmp accept', f'  iifname {vpn_quoted} drop']
    lines += [f'  iifname != "{lan_if}" return', '  meta nfproto ipv6 drop',
              '  udp dport 67 accept', f'  ip saddr != {lan} drop',
              '  ct state invalid drop', '  ct state established,related accept',
              f'  ip daddr {gateway} udp dport 53 accept', f'  ip daddr {gateway} tcp dport 53 accept',
              f'  ip daddr {gateway} tcp dport {tv_port} accept comment "TV installer only"',
              '  ip protocol icmp accept', '  drop', ' }',
              ' chain forward {', '  type filter hook forward priority filter - 5; policy accept;',
              f'  iifname "{lan_if}" meta nfproto ipv6 drop', f'  oifname "{lan_if}" meta nfproto ipv6 drop',
              f'  iifname "{lan_if}" ip saddr != {lan} drop',
              f'  iifname "{lan_if}" ct state invalid drop',
              f'  iifname "{lan_if}" ct mark 0x{BLOCK:x} reject with icmpx type admin-prohibited']
    known = [DIRECT]
    for tunnel in config['tunnels']:
        interface = interface_name(tunnel)
        closed = PREFIX | tunnel['slot']
        opened = closed | 0x10000
        known += [closed, opened]
        lines += [f'  iifname "{lan_if}" ct mark 0x{closed:x} oifname != "{interface}" counter reject with icmpx type admin-prohibited',
                  f'  iifname "{lan_if}" ct mark 0x{opened:x} oifname != {{ "{wan}", "{interface}" }} counter drop']
    lines += [f'  iifname "{lan_if}" ct mark & 0x{MASK:x} == 0x{PREFIX:x} ct mark != {{ ' + ', '.join(f'0x{mark:x}' for mark in known) + ' } counter drop',
              f'  iifname "{lan_if}" tcp dport 853 drop', f'  iifname "{lan_if}" udp dport 853 drop']
    for match in local:
        lines.append(f'  iifname "{lan_if}" oifname "{wan}" {match} ct mark 0x{DIRECT:x} counter accept')
    lines.append(f'  iifname "{lan_if}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop')
    interfaces = [wan] + [interface_name(tunnel) for tunnel in config['tunnels']]
    quoted = '{ ' + ', '.join(f'"{name}"' for name in interfaces) + ' }'
    lines += [f'  iifname "{lan_if}" oifname {quoted} counter accept',
              f'  iifname {quoted} oifname "{lan_if}" ct state established,related counter accept']
    if vpn_interfaces:
        lines += [f'  iifname {vpn_quoted} oifname "{wan}" ip saddr {peer_quoted} counter accept',
                  f'  iifname "{wan}" oifname {vpn_quoted} ip daddr {peer_quoted} ct state established,related counter accept',
                  f'  iifname {vpn_quoted} drop', f'  oifname {vpn_quoted} drop']
    lines += [f'  iifname "{lan_if}" drop', f'  oifname "{lan_if}" drop', ' }',
              ' chain dns_redirect {', '  type nat hook prerouting priority dstnat; policy accept;',
              f'  iifname "{lan_if}" meta nfproto ipv4 udp dport 53 redirect to :{int(dns_port)}',
              f'  iifname "{lan_if}" meta nfproto ipv4 tcp dport 53 redirect to :{int(dns_port)}', ' }',
              ' chain nat {', '  type nat hook postrouting priority srcnat; policy accept;',
              f'  ip saddr {lan} oifname {quoted} masquerade']
    if vpn_interfaces:
        lines.append(f'  ip saddr {peer_quoted} oifname "{wan}" masquerade')
    lines += [' }', '}']
    return '\n'.join(lines) + '\n'


def route_commands(config, gateway, up_interfaces=(), healthy_interfaces=(), topology=None):
    """Prepare terminal policy tables before installing classification rules.

    ``gateway`` is the current WAN default gateway, or None during a WAN outage;
    fail-open tables then keep only their terminal unreachable route.
    """
    topology = topology or topology_module.current()
    config = validate_config(config, topology)
    wan = topology['wan_interface']
    gateway = str(ipaddress.IPv4Address(gateway)) if gateway else None
    commands = []
    for tunnel in config['tunnels']:
        slot = tunnel['slot']
        interface = interface_name(tunnel)
        for opened in (False, True):
            table = str(routing_table(tunnel, opened))
            commands.append(['ip', '-4', 'route', 'replace', 'unreachable', 'default', 'metric', '32767', 'table', table])
            if opened and gateway:
                commands.append(['ip', '-4', 'route', 'replace', 'default', 'via', gateway, 'dev', wan, 'onlink', 'metric', '100', 'table', table])
            elif opened:
                commands.append(['ip', '-4', 'route', 'del', 'default', 'metric', '100', 'table', table])
            if interface in up_interfaces and (not opened or interface in healthy_interfaces):
                peer = tunnel_network(slot)[1]
                commands.append(['ip', '-4', 'route', 'replace', 'default', 'via', peer, 'dev', interface, 'onlink', 'metric', '10', 'table', table])
            else:
                # Ignore ENOENT only in the executor; all other errors matter.
                commands.append(['ip', '-4', 'route', 'del', 'default', 'metric', '10', 'table', table])
            mark = PREFIX | slot | (0x10000 if opened else 0)
            commands.append(['ip', '-4', 'rule', 'ensure', 'priority', str(10000 + slot * 2 + int(opened)),
                             'fwmark', f'0x{mark:x}/0xffffffff', 'lookup', table])
    return commands
