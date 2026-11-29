import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import copy
import unittest

from sluice.config import InvalidConfiguration, default_config, domain, domain_matches, validate_config
from sluice.policy import BLOCK, DIRECT, PREFIX, compile_nft, route_commands, route_mark


TID = '1111111111111111'
PID = '2222222222222222'


def fixture():
    config = default_config()
    config['tunnels'] = [{'id': TID, 'slot': 1, 'name': 'Synthetic test only', 'provider': 'fixture',
                          'country': 'GB', 'protocol': 'wireguard', 'enabled': False, 'dns': ['10.23.0.1']}]
    config['profiles'] = [{'id': PID, 'name': 'Synthetic service', 'country': 'GB', 'enabled': True,
                           'action': 'vpn', 'tunnel_id': TID, 'domains': ['example.invalid'],
                           'cidrs': ['198.18.0.1/32'], 'clients': [], 'priority': 100}]
    return validate_config(config)


class PolicyTests(unittest.TestCase):
    def test_suffix_matching_has_label_boundary(self):
        self.assertEqual(domain('*.ExAmPle.COM.'), 'example.com')
        self.assertTrue(domain_matches('video.example.com', 'example.com'))
        self.assertFalse(domain_matches('notexample.com', 'example.com'))

    def test_enabling_profile_requires_tunnel(self):
        config = fixture()
        config['profiles'][0]['tunnel_id'] = None
        with self.assertRaises(InvalidConfiguration):
            validate_config(config)

    def test_marks_distinguish_explicit_fail_open(self):
        config = fixture()
        rule = config['profiles'][0]
        tunnels = {TID: config['tunnels'][0]}
        self.assertEqual(route_mark(rule, tunnels), PREFIX | 1)
        rule['fail_open'] = True
        self.assertEqual(route_mark(rule, tunnels), PREFIX | 0x10001)

    def test_no_wan_route_in_closed_table(self):
        commands = route_commands(fixture(), '192.168.0.1')
        closed = [command for command in commands if command[-1] == '20001']
        self.assertTrue(any('unreachable' in command for command in closed))
        self.assertFalse(any('eth0' in command for command in closed))

    def test_guard_covers_missing_policy_route_and_deleted_tunnel_marks(self):
        source = compile_nft(fixture())
        self.assertIn('ct mark 0x53000001 oifname != "slv1"', source)
        self.assertIn('ct mark != { 0x5300fffe, 0x53000001, 0x53010001 } counter drop', source)
        self.assertIn('meta mark set ct mark return', source)

    def test_lost_client_lease_never_broadens_scoped_profile(self):
        config = fixture()
        config['profiles'][0]['clients'] = ['00:11:22:33:44:55']
        source = compile_nft(config, {})
        self.assertNotIn('ip daddr { 198.18.0.1/32 } meta mark', source)

    def test_lan_ipv6_cannot_bypass_classification(self):
        source = compile_nft(fixture())
        self.assertIn('iifname "wlan0" meta nfproto ipv6 drop', source)
        self.assertIn('oifname "wlan0" meta nfproto ipv6 drop', source)

    def test_public_management_network_is_rejected(self):
        config = fixture()
        config['settings']['management_networks'] = ['0.0.0.0/0']
        with self.assertRaises(InvalidConfiguration):
            validate_config(config)

    def test_tv_installer_opens_only_gateway_input_without_management_access(self):
        source = compile_nft(fixture())
        section = source.split(' chain input {', 1)[1].split(' chain forward {', 1)[0]
        rule = 'ip daddr 192.168.50.1 tcp dport 8088 accept comment "TV installer only"'
        self.assertIn(rule, section)
        self.assertLess(section.index('iifname != "wlan0" return'), section.index(rule))
        self.assertLess(section.index('meta nfproto ipv6 drop'), section.index(rule))
        self.assertLess(section.index('ip saddr != 192.168.50.0/24 drop'), section.index(rule))
        self.assertNotIn('tcp dport 8443 accept', section.split('iifname != "wlan0" return', 1)[1])

    def test_local_service_never_broadens_without_a_lease_and_selects_one_tcp_tuple(self):
        config = fixture()
        config['settings']['local_services'] = [{'id':'7777777777777777','name':'Synthetic media',
            'address':'192.168.0.20','port':8096,'clients':['00:11:22:33:44:55']}]
        absent = compile_nft(config)
        self.assertNotIn('tcp dport 8096', absent)
        present = compile_nft(config, {'00:11:22:33:44:55':'192.168.50.150'})
        match = 'ether saddr 00:11:22:33:44:55 ip saddr 192.168.50.150 ip daddr 192.168.0.20 tcp dport 8096'
        self.assertIn(match + ' meta mark set 0x5300fffe', present)
        self.assertIn('oifname "eth0" ' + match + ' ct mark 0x5300fffe counter accept', present)
        local = present.split(' chain local_services {')[1].split(' chain input {')[0]
        self.assertLess(local.index('ct mark 0x5300ffff return'), local.index(match))
        forward = present.split(' chain forward {')[1]
        self.assertLess(forward.index(match), forward.index('ip daddr { 0.0.0.0/8'))
        self.assertIn('192.168.0.0/16, 224.0.0.0/3 } drop', forward)

    def test_local_service_validation_rejects_ranges_public_hosts_and_empty_device_scope(self):
        service = {'id':'7777777777777777','name':'Synthetic media','address':'192.168.0.20',
                   'port':8096,'clients':['00:11:22:33:44:55']}
        for changes in ({'address':'192.168.0.0/24'}, {'address':'8.8.8.8'},
                        {'address':'192.168.50.150'}, {'clients':[]}, {'clients':['any']},
                        {'port':0}, {'port':True}, {'port':'8096'}, {'arbitrary':'anything'}):
            config = fixture()
            config['settings']['local_services'] = [dict(service, **changes)]
            with self.subTest(changes=changes), self.assertRaises(InvalidConfiguration):
                validate_config(config)


if __name__ == '__main__':
    unittest.main()
