"""Root-run administrative helpers used by the installer.

Secrets are generated here, never passed as command-line arguments, and are
written only to new owner-only files (O_EXCL, mode 0600). Nothing is printed
except file locations.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import string
import sys

from . import topology as topology_module
from .auth import Auth
from .config import default_config, validate_config
from .store import write_json


ALPHABET = string.ascii_letters + string.digits


def random_secret(length=24):
    return ''.join(secrets.choice(ALPHABET) for _ in range(length))


def write_private(path, text):
    path = Path(path)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
        handle.write(text)


def init_admin(state, password_file):
    """Create the single administrator once; refuse to overwrite an existing one."""
    auth = Auth(Path(state) / 'auth.sqlite3')
    password = random_secret(24)
    if not auth.setup(password):
        raise SystemExit('An administrator already exists; use the web interface to change its password.')
    write_private(password_file, 'Sluice administrator\nusername: admin\npassword: ' + password + '\n'
                  'Sign in, change this password under Settings, then delete this file.\n')
    return password_file


def wifi_passphrase(output):
    """Generate a WPA2 passphrase into a new root-only file (read by the renderer)."""
    write_private(output, random_secret(20) + '\n')
    return output


def check_topology(path):
    value = topology_module.load(path)
    config = default_config(value)
    validate_config(config, value)
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python3 -m sluice.admin')
    commands = parser.add_subparsers(dest='command', required=True)
    admin = commands.add_parser('init-admin', help='create the administrator with a random password')
    admin.add_argument('--state', required=True)
    admin.add_argument('--password-file', required=True)
    wifi = commands.add_parser('wifi-passphrase', help='generate a random WPA2 passphrase file')
    wifi.add_argument('--output', required=True)
    check = commands.add_parser('check-topology', help='validate a topology file and print the normalised form')
    check.add_argument('path')
    initial = commands.add_parser('initial-config', help='write a validated empty configuration')
    initial.add_argument('--topology', required=True)
    initial.add_argument('--output', required=True)
    arguments = parser.parse_args(argv)
    if arguments.command == 'init-admin':
        print('Administrator credentials written to ' + str(init_admin(arguments.state, arguments.password_file)))
    elif arguments.command == 'wifi-passphrase':
        print('Wi-Fi passphrase written to ' + str(wifi_passphrase(arguments.output)))
    elif arguments.command == 'check-topology':
        try:
            value = check_topology(arguments.path)
        except ValueError as error:
            print('Invalid topology: ' + str(error), file=sys.stderr)
            return 2
        print(json.dumps(dict(value, gateway=topology_module.gateway(value),
                              default_dhcp=list(topology_module.default_dhcp(value))), indent=2))
    elif arguments.command == 'initial-config':
        value = topology_module.load(arguments.topology)
        target = Path(arguments.output)
        if target.exists():
            print('Existing configuration retained: ' + str(target))
            return 0
        write_json(target, validate_config(default_config(value), value))
        print('Initial configuration written to ' + str(target))
    return 0


if __name__ == '__main__':
    sys.exit(main())
