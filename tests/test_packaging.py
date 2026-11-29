import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import configparser
from pathlib import Path
import re
import tempfile
import unittest

from sluice import admin, render, topology
from sluice.config import default_config


ROOT = Path(__file__).resolve().parent.parent
UNITS = ROOT / 'packaging' / 'systemd'
INSTALLER = ROOT / 'scripts' / 'sluice-install'


def unit(name):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read(UNITS / name)
    return parser


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.topology = topology.validate(topology.EXAMPLE)
        self.settings = default_config(self.topology)['settings']

    def test_hostapd_rendering_is_escaped_and_band_consistent(self):
        settings = dict(self.settings, ssid='Café "quoted"\\name')
        text = render.hostapd(self.topology, settings, 'synthetic-passphrase-1')
        self.assertIn('ssid2=' + settings['ssid'].encode().hex(), text)
        self.assertNotIn('quoted', text)
        self.assertIn('country_code=GB', text)
        self.assertIn('interface=wlan0', text)
        self.assertIn('vht_oper_chwidth=1', text)
        twenty = render.hostapd(self.topology, dict(settings, wifi_channel=6, wifi_width=20), 'synthetic-passphrase-1')
        self.assertIn('hw_mode=g', twenty)
        self.assertNotIn('vht_oper', twenty)
        for passphrase in ('short', 'x' * 64, 'line\nbreak-passphrase'):
            with self.assertRaises(ValueError):
                render.hostapd(self.topology, settings, passphrase)

    def test_dnsmasq_is_dhcp_only_and_scoped_to_lan(self):
        text = render.dnsmasq(self.topology, self.settings)
        self.assertIn('port=0', text)
        self.assertIn('interface=wlan0', text)
        self.assertIn('dhcp-range=192.168.50.100,192.168.50.200,255.255.255.0,1h', text)
        self.assertIn('dhcp-option=option:dns-server,192.168.50.1', text)
        with self.assertRaises(ValueError):
            render.dnsmasq(self.topology, dict(self.settings, dhcp_start='10.0.0.5'))

    def test_generated_runtime_values(self):
        self.assertIn('SLUICE_TV_BIND=192.168.50.1:8088', render.runtime_env(self.topology))
        self.assertIn('IPAddressAllow=192.168.50.0/24', render.tv_dropin(self.topology))
        self.assertIn('net.ipv6.conf.wlan0.disable_ipv6=1', render.sysctl(self.topology))

    def test_admin_secrets_go_only_to_new_private_files(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'credentials.txt'
            admin.init_admin(directory, target)
            self.assertIn('username: admin', target.read_text())
            with self.assertRaises(SystemExit):
                admin.init_admin(directory, Path(directory) / 'second.txt')
            with self.assertRaises(FileExistsError):
                admin.wifi_passphrase(target)
            if _os.name == 'posix':
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)


class UnitHardeningTests(unittest.TestCase):
    def test_every_unit_has_no_new_privileges_and_bounded_capabilities(self):
        for path in UNITS.glob('*.service'):
            service = unit(path.name)['Service']
            with self.subTest(unit=path.name):
                self.assertEqual(service.get('NoNewPrivileges'), 'yes')
                self.assertIn('CapabilityBoundingSet', service)

    def test_web_and_tv_services_are_unprivileged_and_separate(self):
        web, tv = unit('sluice-web.service')['Service'], unit('sluice-tv-delivery.service')['Service']
        self.assertEqual(web['CapabilityBoundingSet'], '')
        self.assertEqual(tv['CapabilityBoundingSet'], '')
        self.assertEqual(web['User'], 'sluice-web')
        self.assertEqual(tv['User'], 'sluice-tv')
        self.assertNotIn('sluice-control', tv.get('SupplementaryGroups', ''))
        self.assertEqual(tv['RestrictAddressFamilies'], 'AF_INET')
        self.assertEqual(tv['IPAddressDeny'], 'any')
        self.assertIn('/run/sluice', tv['InaccessiblePaths'])
        self.assertIn('--forwarded-allow-ips=', web['ExecStart'])

    def test_vpn_workers_are_dynamic_and_namespaced(self):
        service = unit('sluice-vpn@.service')['Service']
        self.assertEqual(service['DynamicUser'], 'yes')
        self.assertEqual(service['NetworkNamespacePath'], '/run/netns/sl-%i')


class InstallerSafetyTests(unittest.TestCase):
    text = INSTALLER.read_text()

    def test_no_global_firewall_flush_or_main_route_replacement(self):
        for forbidden in (r'flush ruleset', r'nft\s+flush', r'ip\s+(-4\s+)?route\s+(replace|add|del)\s+default(?!.*table)',
                          r'iptables\s+-F', r'apt(-get)?\s+(dist-|full-)?upgrade', r'NOPASSWD', r'mkfs', r'parted'):
            self.assertIsNone(re.search(forbidden, self.text), forbidden)

    def test_rollback_is_armed_before_network_changes_and_confirm_needs_new_session(self):
        install = self.text[self.text.index('cmd_install() {'):self.text.index('cmd_confirm() {')]
        real = install.index('arm_rollback "$directory"')
        self.assertLess(real, install.index('create_accounts; install_code; install_state; install_units; start_services\n'))
        self.assertIn('DRY RUN', install[:real])  # the dry-run branch returns before anything is armed or applied
        confirm = self.text[self.text.index('cmd_confirm() {'):self.text.index('cmd_rollback() {')]
        self.assertIn('[ "$current" != "$original" ]', confirm)
        self.assertLess(confirm.index('validate_running'), confirm.index('systemctl disable --now "$unit.timer"'))

    def test_module_invocations_keep_pythonpath_and_rollback_survives_reboot(self):
        # `python3 -I` drops PYTHONPATH, which made every module call fail.
        self.assertNotIn('python3 -I -m', self.text)
        self.assertIn('Persistent=true', self.text)
        self.assertNotIn('systemd-run', self.text)
        # sudo resets SSH_CONNECTION; it must be recovered from the process chain.
        self.assertIn('/proc/$pid/environ', self.text)
        preflight = self.text[self.text.index('preflight() {'):self.text.index('snapshot_state() {')]
        self.assertIn('fail "topology file is invalid"; return 1', preflight)
        self.assertIn('rollback is pending', preflight)

    def test_secrets_are_never_command_line_arguments(self):
        self.assertNotRegex(self.text, r'--password(?!-file)')
        self.assertNotRegex(self.text, r'wpa_passphrase=')


if __name__ == '__main__':
    unittest.main()
