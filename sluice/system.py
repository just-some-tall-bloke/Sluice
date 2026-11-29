"""Bounded native operations shared by the broker and isolated kernel tests."""
import json
import os
import re
import subprocess


def redact(value):
    value = re.sub(r'(?m)^(PrivateKey|PresharedKey)\s*=.*$', r'\1 = [redacted]', value)
    value = re.sub(r'-----BEGIN [^-]+-----.*?-----END [^-]+-----', '[redacted PEM]', value, flags=re.S)
    value = re.sub(r'(auth-token(?:-user)?[= ,:]+)[^,\s\'\"]+', r'\1[redacted]', value, flags=re.I)
    return re.sub(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/])', '[redacted-key]', value)


class NativeError(RuntimeError):
    pass


class Native:
    def __init__(self, prefix=()):
        self.prefix = list(prefix)

    def run(self, arguments, *, input=None, check=True, timeout=12, private=False):
        if not isinstance(arguments, (list, tuple)) or not all(isinstance(item, str) for item in arguments):
            raise TypeError('Native commands require a string argument array')
        environment = dict(os.environ, PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
        try:
            result = subprocess.run(self.prefix + list(arguments), input=input, text=True,
                                    capture_output=True, timeout=timeout, env=environment)
        except subprocess.TimeoutExpired:
            raise NativeError('Native operation timed out') from None
        if check and result.returncode:
            detail = 'Private configuration operation failed' if private else redact(result.stderr.strip() or result.stdout.strip())[:1500]
            raise NativeError(detail or f'Native operation failed with status {result.returncode}')
        return result

    def json(self, arguments):
        return json.loads(self.run(arguments).stdout)

    def apply_nft(self, source):
        exists = self.run(['nft', 'list', 'table', 'inet', 'sluice'], check=False).returncode == 0
        transaction = ('delete table inet sluice\n' if exists else '') + source
        self.run(['nft', '--check', '--file', '-'], input=transaction)
        self.run(['nft', '--file', '-'], input=transaction)

    def reconcile_routes(self, commands):
        for command in commands:
            if command[:4] == ['ip', '-4', 'rule', 'ensure']:
                priority = int(command[5])
                mark = int(command[7].split('/')[0], 0)
                table = int(command[9])
                entries = [rule for rule in self.json(['ip', '-j', '-4', 'rule', 'show']) if rule.get('priority') == priority]
                if entries:
                    def number(value):
                        return int(value, 0) if isinstance(value, str) else value
                    if len(entries) != 1 or number(entries[0].get('fwmark')) != mark or number(entries[0].get('table')) != table:
                        raise NativeError('Reserved routing-rule priority is already used by another policy')
                    continue
                command = command[:3] + ['add'] + command[4:]
            result = self.run(command, check=False)
            if result.returncode:
                if command[:4] == ['ip', '-4', 'route', 'del'] and ('No such process' in result.stderr or 'No such file' in result.stderr):
                    continue
                raise NativeError(redact(result.stderr.strip())[:1500])
