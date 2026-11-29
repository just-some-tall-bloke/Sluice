import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import base64
import unittest

from sluice.vpn_import import InvalidConfig, import_openvpn, import_wireguard


# Synthetic parser fixtures only; never deployed or used as provider credentials.
KEY = base64.b64encode(bytes(range(32))).decode()
WG = f'''[Interface]
PrivateKey = {KEY}
Address = 10.23.0.2/32
DNS = 10.23.0.1
Table = auto
[Peer]
PublicKey = {KEY}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.invalid:51820
PersistentKeepalive = 25
'''
OVPN = '''client
dev tun
proto udp
remote vpn.example.invalid 1194
auth-user-pass
redirect-gateway def1
<ca>
-----BEGIN CERTIFICATE-----
Synthetic parser fixture, never used for a connection
-----END CERTIFICATE-----
</ca>
'''


class VPNImportTests(unittest.TestCase):
    def test_wireguard_preserves_host_default_and_extracts_dns(self):
        result = import_wireguard(WG)
        self.assertIn('Table = off', result.native)
        self.assertNotIn('DNS =', result.native)
        self.assertEqual(result.dns, ['10.23.0.1'])

    def test_wireguard_rejects_all_executable_hooks(self):
        for option in ('PreUp', 'PostUp', 'PreDown', 'PostDown'):
            with self.subTest(option=option), self.assertRaises(InvalidConfig):
                import_wireguard(WG.replace('[Peer]', f'{option} = touch /tmp/forbidden\n[Peer]'))

    def test_wireguard_rejects_management_address_overlap(self):
        with self.assertRaises(InvalidConfig):
            import_wireguard(WG.replace('10.23.0.2/32', '192.168.0.10/24'))

    def test_wireguard_rejects_invalid_keys_without_echoing_them(self):
        with self.assertRaises(InvalidConfig) as error:
            import_wireguard(WG.replace(KEY, 'secret-do-not-print'))
        self.assertNotIn('secret-do-not-print', str(error.exception))

    def test_wireguard_rejects_duplicate_key_and_invalid_endpoint(self):
        for value in (WG.replace('DNS =', 'PrivateKey = ' + KEY + '\nDNS ='),
                      WG.replace('vpn.example.invalid:51820', 'vpn.example.invalid;command:51820')):
            with self.assertRaises(InvalidConfig):
                import_wireguard(value)

    def test_openvpn_regenerates_safe_client_routing(self):
        result = import_openvpn(OVPN)
        self.assertNotIn('redirect-gateway', result.native)
        self.assertIn('route-noexec', result.native)
        self.assertIn('dev-type tun', result.native)
        self.assertIn('remote-cert-tls server', result.native)
        self.assertTrue(result.needs_credentials)

    def test_openvpn_rejects_file_access_code_execution_and_management(self):
        for option in ('up /tmp/run', 'plugin /tmp/plugin.so', 'config /etc/shadow',
                       'ca /etc/passwd', 'auth-user-pass /etc/shadow',
                       'log /etc/sudoers', 'management 0.0.0.0 5555',
                       'script-security 2', 'provider-path /tmp/plugins'):
            with self.subTest(option=option), self.assertRaises(InvalidConfig):
                import_openvpn(OVPN + option + '\n')

    def test_openvpn_rejects_nested_or_unclosed_blocks(self):
        for value in (OVPN.replace('</ca>', '<key>'), OVPN.replace('</ca>', '')):
            with self.assertRaises(InvalidConfig):
                import_openvpn(value)

    def test_rejects_nuls_and_oversized_uploads(self):
        for value in (WG + '\0', WG * 10000):
            with self.assertRaises(InvalidConfig):
                import_wireguard(value)


if __name__ == '__main__':
    unittest.main()
