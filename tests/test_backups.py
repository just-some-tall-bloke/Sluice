import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import base64
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock

import threading

from sluice import topology
from sluice.backups import inspect_backup
from sluice.config import default_config
from sluice.operations import Operations
from sluice.store import encrypt_backup
from sluice.web import COOKIE, create_app


class BackupIntegrationTests(unittest.TestCase):
    password = 'synthetic-test-backup-passphrase'

    def test_operation_export_roundtrips_through_unprivileged_validator(self):
        broker = Mock()
        broker.configuration.return_value = default_config()
        value = Operations(broker, Path('/unused-test-root')).export_backup({'password': self.password})
        result = inspect_backup({'data': value['data'], 'password': self.password})
        self.assertTrue(result['validated'])
        self.assertEqual(result['tunnels'], 0)
        with self.assertRaises(ValueError):
            inspect_backup({'data': value['data'], 'password': self.password + 'wrong'})

    def test_export_without_version_tag_is_rejected(self):
        value = {'format':'sluice-backup-1','config':default_config(),'providers':{}}
        data = base64.b64encode(encrypt_backup(value,self.password)).decode()
        with self.assertRaises(ValueError):
            inspect_backup({'data':data,'password':self.password})

    def restore_fixture(self, current):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / 'secrets').mkdir(); (root / 'tunnel-meta').mkdir()
        broker = Mock()
        broker.configuration.return_value = current
        broker.topology = topology.current()
        broker.lock = threading.RLock()
        broker.apply.side_effect = lambda value: {'revision': 1, 'warnings': []}
        broker.sync_credentials.side_effect = lambda tunnel: (root / 'tunnel-meta' / (tunnel['id'] + '.json')).write_text('{}')
        return root, broker

    def synthetic_backup(self):
        config = default_config()
        config['tunnels'].append({'id': 'a' * 16, 'slot': 3, 'name': 'Synthetic', 'country': 'GB', 'provider': '',
                                  'protocol': 'wireguard', 'enabled': True, 'dns': ['10.2.0.1']})
        config['settings']['management_networks'] = ['10.9.0.0/24']
        source = ('[Interface]\nPrivateKey = ' + base64.b64encode(b'k' * 32).decode() + '\nAddress = 10.2.0.2/32\n'
                  '[Peer]\nPublicKey = ' + base64.b64encode(b'p' * 32).decode() + '\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.invalid:51820\n')
        value = {'backup_version': 1, 'format': 'sluice-backup-1', 'config': config,
                 'providers': {'a' * 16: {'protocol': 'wireguard', 'source': source, 'username': '', 'password': ''}}}
        return {'data': base64.b64encode(encrypt_backup(value, self.password)).decode(), 'password': self.password}

    def test_restore_onto_fresh_install_disables_tunnels_and_keeps_management_access(self):
        current = default_config()
        root, broker = self.restore_fixture(current)
        result = Operations(broker, root).restore_backup(self.synthetic_backup())
        self.assertTrue(result['restored'])
        applied = broker.apply.call_args[0][0]
        self.assertFalse(applied['tunnels'][0]['enabled'])
        self.assertEqual(applied['settings']['management_networks'], current['settings']['management_networks'])
        self.assertTrue((root / 'secrets' / ('a' * 16 + '.json')).exists())

    def test_restore_refuses_populated_installation_and_rolls_back_files_on_failure(self):
        populated = default_config()
        populated['clients'].append({'id': 'c' * 16, 'mac': '02:00:00:00:00:01', 'mode': 'direct'})
        root, broker = self.restore_fixture(populated)
        with self.assertRaises(ValueError):
            Operations(broker, root).restore_backup(self.synthetic_backup())
        broker.apply.assert_not_called()
        root, broker = self.restore_fixture(default_config())
        broker.apply.side_effect = RuntimeError('synthetic apply failure')
        with self.assertRaises(RuntimeError):
            Operations(broker, root).restore_backup(self.synthetic_backup())
        self.assertEqual(list((root / 'secrets').iterdir()), [])
        self.assertEqual(list((root / 'tunnel-meta').iterdir()), [])

    def test_backup_provider_records_reject_unknown_fields(self):
        backup = self.synthetic_backup()
        from sluice.store import decrypt_backup
        value = decrypt_backup(base64.b64decode(backup['data']), self.password)
        value['providers']['a' * 16]['post_up'] = 'synthetic-not-executed'
        data = base64.b64encode(encrypt_backup(value, self.password)).decode()
        with self.assertRaises(ValueError):
            inspect_backup({'data': data, 'password': self.password})

    def test_unknown_or_inconsistent_backup_schema_is_rejected(self):
        for value in ({'backup_version':2,'format':'sluice-backup-1','config':default_config(),'providers':{}},
                      {'backup_version':1,'format':'sluice-backup-1','config':default_config(),'providers':{'unregistered':{}}}):
            data = base64.b64encode(encrypt_backup(value,self.password)).decode()
            with self.assertRaises(ValueError):
                inspect_backup({'data':data,'password':self.password})

    def test_authenticated_http_validation_does_not_invoke_privileged_broker(self):
        with tempfile.TemporaryDirectory() as directory:
            rpc = Mock()
            app = create_app(directory, rpc)
            app.testing = True
            token, csrf = app.extensions['sluice_auth'].create(authenticated=True)
            client = app.test_client()
            client.set_cookie(COOKIE, token, secure=True)
            value = {'backup_version':1,'format':'sluice-backup-1','config':default_config(),'providers':{}}
            encrypted = base64.b64encode(encrypt_backup(value,self.password)).decode()
            response = client.post('/api/rpc/backup.inspect',base_url='https://localhost',
                                   json={'password':self.password,'data':encrypted},headers={'X-CSRF-Token':csrf})
            self.assertEqual(response.status_code,200)
            self.assertTrue(response.json['result']['validated'])
            rpc.assert_not_called()
