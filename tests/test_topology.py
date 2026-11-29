import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import copy
import json
from pathlib import Path
import tempfile
import unittest

from sluice import topology
from sluice.config import InvalidConfiguration, default_config, validate_config
from sluice.policy import compile_nft, route_commands
from sluice.vpn_import import InvalidConfig, import_wireguard


ALTERNATE = dict(topology.EXAMPLE, wan_interface='enx0', lan_interface='wlx1', lan_cidr='10.44.7.0/28',
                 ssh_networks=['172.20.0.0/24'], management_networks=['172.20.0.0/24', '10.1.0.0/16'],
                 upstream_dns=['172.20.0.1'], management_port=9443, tv_delivery_port=9088, wifi_country='DE')


class TopologyValidationTests(unittest.TestCase):
    def test_example_and_alternate_topologies_validate_and_derive_addresses(self):
        value = topology.validate(ALTERNATE)
        self.assertEqual(topology.gateway(value), '10.44.7.1')
        start, end = topology.default_dhcp(value)
        self.assertEqual(end, '10.44.7.14')
        self.assertGreater(int(start.rsplit('.', 1)[1]), 1)
        self.assertEqual(topology.default_dhcp(topology.validate(topology.EXAMPLE)), ('192.168.50.100', '192.168.50.200'))

    def test_unsafe_or_overlapping_choices_are_rejected(self):
        bad = [
            dict(ALTERNATE, lan_interface='enx0'),                       # same interface
            dict(ALTERNATE, lan_cidr='8.8.8.0/24'),                      # public LAN
            dict(ALTERNATE, lan_cidr='10.44.0.0/8'),                     # too large
            dict(ALTERNATE, lan_cidr='10.44.7.0/30'),                    # too small
            dict(ALTERNATE, ssh_networks=['10.44.7.0/24']),             # SSH overlaps LAN
            dict(ALTERNATE, management_networks=['10.0.0.0/8']),        # management includes LAN
            dict(ALTERNATE, ssh_networks=[]),                            # SSH path required
            dict(ALTERNATE, upstream_dns=['10.44.7.1']),                # resolver loops to LAN
            dict(ALTERNATE, upstream_dns=['127.0.0.1']),
            dict(ALTERNATE, wan_interface='eth0"; flush ruleset'),     # injection attempt
            dict(ALTERNATE, wan_interface='slv1'),                       # reserved tunnel prefix
            dict(ALTERNATE, lan_interface='averyveryverylongname0'),
            dict(ALTERNATE, tv_delivery_port=9443),                      # port clash
            dict(ALTERNATE, management_port=22),
            dict(ALTERNATE, wifi_country='gb'),
            dict(ALTERNATE, schema_version=2),
            dict(ALTERNATE, unexpected=True),
        ]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(topology.InvalidTopology):
                topology.validate(value)

    def test_missing_file_is_an_explicit_error(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(topology.InvalidTopology):
                topology.load(Path(directory) / 'absent.json')
            path = Path(directory) / 'topology.json'
            path.write_text(json.dumps(ALTERNATE))
            try:
                self.assertEqual(topology.load(path)['lan_cidr'], '10.44.7.0/28')
            finally:
                topology.use(topology.EXAMPLE)


class TopologyCompilationTests(unittest.TestCase):
    def test_firewall_uses_only_configured_topology(self):
        value = topology.validate(ALTERNATE)
        config = default_config(value)
        source = compile_nft(config, topology=value)
        for leftover in ('192.168.50', 'wlan0', '"eth0"', '8443', '8088', '192.168.0.0/24'):
            self.assertNotIn(leftover, source)
        self.assertIn('iifname "enx0" ip saddr 172.20.0.0/24 tcp dport 22 accept', source)
        self.assertIn('iifname "enx0" ip saddr 10.1.0.0/16 tcp dport 9443 accept', source)
        self.assertIn('iifname "enx0" tcp dport { 22, 9443 } drop', source)
        self.assertIn('ip daddr 10.44.7.1 tcp dport 9088 accept comment "TV installer only"', source)
        self.assertIn('ip saddr != 10.44.7.0/28 drop', source)
        self.assertIn('ip saddr 10.44.7.0/28 oifname { "enx0" } masquerade', source)

    def test_ssh_access_does_not_depend_on_web_management_settings(self):
        value = topology.validate(ALTERNATE)
        config = default_config(value)
        config['settings']['management_networks'] = ['10.1.0.0/16']
        source = compile_nft(config, topology=value)
        self.assertIn('ip saddr 172.20.0.0/24 tcp dport 22 accept', source)
        self.assertNotIn('172.20.0.0/24 tcp dport 9443', source)

    def test_client_addresses_outside_configured_lan_never_reach_nft(self):
        value = topology.validate(ALTERNATE)
        config = default_config(value)
        config['settings']['local_services'] = [{'id': 'a' * 16, 'name': 'Synthetic', 'address': '172.20.0.9',
                                                 'port': 8000, 'clients': ['02:00:00:00:00:01']}]
        source = compile_nft(config, {'02:00:00:00:00:01': '192.168.50.9'}, topology=value)
        self.assertNotIn('192.168.50.9', source)
        source = compile_nft(config, {'02:00:00:00:00:01': '10.44.7.9'}, topology=value)
        self.assertIn('ether saddr 02:00:00:00:00:01 ip saddr 10.44.7.9 ip daddr 172.20.0.9 tcp dport 8000', source)

    def test_wan_outage_leaves_fail_open_tables_terminal(self):
        value = topology.validate(ALTERNATE)
        config = default_config(value)
        config['tunnels'].append({'id': 'b' * 16, 'slot': 1, 'name': 'Synthetic', 'country': 'GB', 'protocol': 'wireguard',
                                  'enabled': True, 'dns': ['10.2.0.1']})
        commands = route_commands(config, None, topology=value)
        self.assertFalse(any('via' in command and 'enx0' in command for command in commands))
        self.assertIn(['ip', '-4', 'route', 'replace', 'unreachable', 'default', 'metric', '32767', 'table', '30001'], commands)
        commands = route_commands(config, '172.20.0.1', topology=value)
        self.assertIn(['ip', '-4', 'route', 'replace', 'default', 'via', '172.20.0.1', 'dev', 'enx0', 'onlink', 'metric', '100', 'table', '30001'], commands)


class ConfigurationBoundaryTests(unittest.TestCase):
    def test_unknown_fields_cannot_be_persisted(self):
        for mutate in (lambda c: c.update(extra=1),
                       lambda c: c['settings'].update(shell='x'),
                       lambda c: c['clients'].append({'id': 'c' * 16, 'mac': '02:00:00:00:00:01', 'post_up': 'x'}),
                       lambda c: c['profiles'].append({'id': 'd' * 16, 'name': 'P', 'enabled': False, 'action': 'direct',
                                                       'domains': [], 'cidrs': [], 'clients': [], 'kind': 'x'})):
            config = default_config()
            mutate(config)
            with self.assertRaises(InvalidConfiguration):
                validate_config(config)

    def test_management_networks_cannot_include_client_lan(self):
        config = default_config()
        config['settings']['management_networks'] = ['192.168.0.0/16']
        with self.assertRaises(InvalidConfiguration):
            validate_config(config)

    def test_tunnel_addresses_may_not_overlap_installation_networks(self):
        key = 'a' * 43 + '='
        for address in ('192.168.50.7/32', '192.168.0.9/32', '169.254.128.2/32'):
            source = f'[Interface]\nPrivateKey = {key}\nAddress = {address}\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.invalid:51820\n'
            with self.subTest(address=address), self.assertRaises(InvalidConfig):
                import_wireguard(source)


if __name__ == '__main__':
    unittest.main()
