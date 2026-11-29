import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
import zipfile

from sluice.tv_apps import FORMAT, TVApps, bundle, validate
from sluice.web import COOKIE, create_app


def launcher(**changes):
    return dict({'id': 'sl-' + 'a' * 24, 'name': 'Synthetic TV app', 'kind': 'hosted',
                 'url': 'https://example.com/tv/#/home'}, **changes)


class TVAppsTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / 'tv.sqlite3'
        self.store = TVApps(self.path)

    def tearDown(self):
        self.directory.cleanup()

    def test_persistence_generated_namespace_edit_and_delete(self):
        item = self.store.save(launcher(id=''))
        self.assertRegex(item['id'], r'^sl-[a-f0-9]{24}$')
        item['name'] = 'Updated'
        self.store.save(item)
        self.assertEqual(TVApps(self.path).get(item['id'])['name'], 'Updated')
        self.store.delete(item['id'])
        self.assertEqual(self.store.list(), [])
        with self.assertRaises(ValueError):
            self.store.save(item)

    def test_urls_and_untrusted_metadata_cannot_inject_code_or_system_ids(self):
        for value in ('javascript:alert(1)', 'data:text/html,x', 'file:///etc/passwd',
                      'https://user:pass@example.com/', 'https://example.com\\@evil.test/',
                      'https://example.com:99999/', 'https://example.com/\nheader', 'https://bad_host.test'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate(launcher(url=value))
        for identifier in ('netflix', '../../etc/passwd', 'sl-'+'a'*24+'\n'):
            with self.assertRaises(ValueError):
                validate(launcher(id=identifier))
        for change in ({'kind': 'apk'}, {'name': '<' * 101}, {'notes': 'x' * 2001}, {'shell': 'anything'}):
            with self.assertRaises(ValueError):
                validate(launcher(**change))
        self.assertEqual(validate(launcher(url='http://192.168.0.2:8080/app'))['url'], 'http://192.168.0.2:8080/app')

    def test_import_is_atomic_bounded_and_merges_stable_ids(self):
        self.store.import_library({'format': FORMAT, 'apps': [launcher()]})
        with self.assertRaises(ValueError):
            self.store.import_library({'format': FORMAT, 'apps': [launcher(name='Must roll back'), launcher(id='bad')]})
        self.assertEqual(self.store.get(launcher()['id'])['name'], 'Synthetic TV app')
        self.store.import_library({'format': FORMAT, 'apps': [launcher(name='Merged')]})
        self.assertEqual(len(self.store.list()), 1)
        self.assertEqual(self.store.list()[0]['name'], 'Merged')
        with self.assertRaises(ValueError):
            self.store.import_library({'format': FORMAT, 'apps': [launcher(), launcher()]})
        full = [launcher(id='sl-' + f'{i:024x}') for i in range(100)]
        # Existing record plus 100 distinct records would exceed the total cap.
        with self.assertRaises(ValueError):
            self.store.import_library({'format': FORMAT, 'apps': full})
        self.assertEqual(len(self.store.list()), 1)

    def test_bundle_is_portable_escaped_and_has_no_privileged_fallback(self):
        item = launcher(name='</script><script>alert(1)</script>\u2028end')
        with zipfile.ZipFile(io.BytesIO(bundle(item))) as archive:
            self.assertEqual(set(archive.namelist()), {'index.html', 'style.css', 'installer.js', 'README.txt', 'app.js', 'launcher.json', 'icon.png'})
            script = archive.read('app.js').decode()
            self.assertNotIn('</script>', script)
            self.assertNotIn('\u2028', script)
            data = json.loads(script.removeprefix('window.SLUICE_TV_APP = ').removesuffix(';\n'))
            self.assertEqual(data['name'], item['name'])
            self.assertTrue(archive.read('icon.png').startswith(b'\x89PNG'))
            installer = archive.read('installer.js')
            self.assertNotIn(b'fileWrite', installer)
            self.assertNotIn(b'HiUtils_createRequest', installer)
            exported = json.loads(archive.read('launcher.json'))
            self.store.import_library(exported)
            self.assertEqual(self.store.get(item['id'])['name'], item['name'])


class TVWebTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.rpc = Mock(return_value={})
        self.app = create_app(self.directory.name, self.rpc)
        self.app.testing = True
        self.client = self.app.test_client()

    def tearDown(self):
        self.directory.cleanup()

    def get(self, path):
        return self.client.get(path, base_url='https://localhost')

    def post(self, path, **kwargs):
        return self.client.post(path, base_url='https://localhost', **kwargs)

    def test_auth_csrf_crud_export_import_and_bundle_without_broker(self):
        self.assertEqual(self.get('/api/tv-apps').status_code, 401)
        self.assertEqual(self.post('/api/tv-apps', json={}).status_code, 401)
        token, csrf = self.app.extensions['sluice_auth'].create(authenticated=True)
        self.client.set_cookie(COOKIE, token, domain='localhost')
        self.assertEqual(self.post('/api/tv-apps', json={}).status_code, 403)
        headers = {'X-CSRF-Token': csrf}
        item = self.post('/api/tv-apps', json=launcher(id=''), headers=headers).json['result']
        exported = self.get('/api/tv-apps').json
        self.assertEqual(len(exported['apps']), 1)
        response = self.get('/api/tv-apps/' + item['id'] + '/bundle')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'application/zip')
        self.assertIn('attachment;', response.headers['Content-Disposition'])
        self.assertEqual(self.post('/api/tv-apps/' + item['id'] + '/delete', json={}, headers=headers).status_code, 200)
        self.assertEqual(self.post('/api/tv-apps/import', json=exported, headers=headers).status_code, 200)
        self.assertEqual(self.get('/api/tv-apps').json, exported)
        self.assertEqual(self.post('/api/tv-apps/import', json={'format': 'apk', 'apps': []}, headers=headers).status_code, 400)
        self.assertEqual(self.post('/api/tv-apps', json=launcher(url='javascript:alert(1)'), headers=headers).status_code, 400)
        response = self.post('/api/tv-apps/import', data='x' * (1024*1024+1), headers=headers, content_type='application/json')
        self.assertEqual(response.status_code, 413)
        self.rpc.assert_not_called()


if __name__ == '__main__':
    unittest.main()
