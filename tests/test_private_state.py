import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import copy
import tempfile
from pathlib import Path
import unittest

import socketserver
if not hasattr(socketserver, 'UnixStreamServer'):
    raise unittest.SkipTest('Broker tests need a POSIX platform (Unix sockets, pwd); run them on Linux/CI')
from sluice.broker import Broker
from sluice.learning import Learning
from sluice.operations import Operations
from sluice.store import decrypt_backup, encrypt_backup


class PrivateStateTests(unittest.TestCase):
    def test_encrypted_backup_authenticates_password_and_content(self):
        value = {'backup_version': 1, 'config': {'schema_version': 1}, 'secret': 'synthetic-test-only'}
        encrypted = encrypt_backup(value, 'synthetic-test-passphrase')
        self.assertNotIn(b'synthetic-test-only', encrypted)
        self.assertEqual(decrypt_backup(encrypted, 'synthetic-test-passphrase'), value)
        with self.assertRaises(ValueError):
            decrypt_backup(encrypted, 'another-test-passphrase')
        with self.assertRaises(ValueError):
            decrypt_backup(encrypted[:-1] + bytes([encrypted[-1] ^ 1]), 'synthetic-test-passphrase')

    def test_dns_uid_cannot_request_privileged_management(self):
        broker = Broker.__new__(Broker)
        broker.dns_uid, broker.web_uid = 101, 102
        broker.operations = Operations(broker, None)
        with self.assertRaises(PermissionError):
            broker.dispatch('tunnel.action', {'action': 'start'}, 101)
        with self.assertRaises(PermissionError):
            broker.dispatch('config.get', {}, 999)
        with self.assertRaises(ValueError):
            broker.dispatch('arbitrary.shell', {'command': 'not-executed'}, 102)

    def test_learning_records_selected_client_only_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            learning = Learning(Path(directory) / 'learning.json')
            session = learning.start('192.168.50.2', 30, 'Synthetic privacy test')
            learning.query('192.168.50.3', 'unselected.example.invalid', [], [])
            learning.query('192.168.50.2', 'selected.example.invalid', [], [])
            learning.query('192.168.50.2', 'selected.example.invalid', [], [])
            result = learning.get(session['id'])
            self.assertNotIn('unselected.example.invalid', result['domains'])
            self.assertEqual(result['domains']['selected.example.invalid']['count'], 2)
            learning.stop(session['id'])
            learning.query('192.168.50.2', 'after-stop.example.invalid', [], [])
            self.assertNotIn('after-stop.example.invalid', learning.get(session['id'])['domains'])
            learning.delete(session['id'])
            self.assertEqual(learning.summaries(), [])


if __name__ == '__main__':
    unittest.main()
