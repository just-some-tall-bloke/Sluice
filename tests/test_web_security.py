import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import io
import re
import tempfile
import unittest
from unittest.mock import Mock

from sluice.web import COOKIE, create_app


class WebSecurityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.rpc = Mock(return_value={})
        self.app = create_app(self.directory.name, self.rpc)
        self.app.testing = True
        self.auth = self.app.extensions['sluice_auth']
        self.password = 'synthetic-only-password-123'
        self.auth.setup(self.password)
        self.client = self.app.test_client()

    def tearDown(self):
        self.directory.cleanup()

    def get(self, url, **kwargs):
        return self.client.get(url, base_url='https://localhost', **kwargs)

    def post(self, url, **kwargs):
        return self.client.post(url, base_url='https://localhost', **kwargs)

    def csrf(self):
        response = self.get('/login')
        return re.search(rb'name="csrf" value="([0-9a-f]+)"', response.data)[1].decode()

    def login(self):
        csrf = self.csrf()
        old = self.client.get_cookie(COOKIE).value
        response = self.post('/login', data={'csrf': csrf, 'username': 'admin', 'password': self.password})
        self.assertEqual(response.status_code, 302)
        new = self.client.get_cookie(COOKIE).value
        self.assertNotEqual(old, new)
        self.assertIsNone(self.auth.session(old))
        return self.auth.session(new)['csrf']

    def test_requires_authentication_and_denies_nonlocal_sources(self):
        self.assertEqual(self.get('/api/snapshot').status_code, 401)
        self.assertEqual(self.get('/login', environ_overrides={'REMOTE_ADDR': '203.0.113.9'}).status_code, 403)
        self.rpc.assert_not_called()

    def test_csrf_prevents_login_and_privileged_posts(self):
        self.assertEqual(self.post('/login', data={'username': 'admin', 'password': self.password}).status_code, 403)
        self.login()
        self.assertEqual(self.post('/api/rpc/tunnel.action', json={'id': '0'*16, 'action': 'start'}).status_code, 403)
        self.rpc.assert_not_called()

    def test_cookie_flags_rotation_revocation_and_security_headers(self):
        response = self.get('/login')
        cookie = response.headers['Set-Cookie']
        for flag in ('Secure', 'HttpOnly', 'SameSite=Strict', 'Path=/'):
            self.assertIn(flag, cookie)
        self.assertIn("frame-ancestors 'none'", response.headers['Content-Security-Policy'])
        csrf = self.login()
        self.assertEqual(self.post('/logout', data={'csrf': csrf}).status_code, 302)
        self.assertEqual(self.get('/api/snapshot').status_code, 401)

    def test_operation_allowlist_and_upload_filename_cannot_select_a_path(self):
        csrf = self.login()
        headers = {'X-CSRF-Token': csrf}
        self.assertEqual(self.post('/api/rpc/arbitrary.shell', json={}, headers=headers).status_code, 404)
        self.rpc.assert_not_called()
        response = self.post('/api/vpn-import', headers=headers, data={'file': (io.BytesIO(b'synthetic source'), '../../etc/sudoers'), 'protocol': 'openvpn', 'name': 'Synthetic', 'country': 'GB'})
        self.assertEqual(response.status_code, 200)
        args = self.rpc.call_args.args
        self.assertEqual(args[0], 'tunnel.import')
        self.assertEqual(args[1]['source'], 'synthetic source')
        self.assertNotIn('../../etc/sudoers', str(args))

    def test_failed_logins_are_rate_limited(self):
        csrf = self.csrf()
        for _ in range(8):
            response = self.post('/login', data={'csrf': csrf, 'username': 'admin', 'password': 'wrong'})
            self.assertEqual(response.status_code, 401)
        response = self.post('/login', data={'csrf': csrf, 'username': 'admin', 'password': self.password})
        self.assertIn(b'Too many attempts', response.data)

    def test_non_ascii_username_is_a_normal_failed_login(self):
        csrf=self.csrf()
        response=self.post('/login',data={'csrf':csrf,'username':'adm\u00edn','password':self.password})
        self.assertEqual(response.status_code,401)
        self.assertIn(b'Username or password is incorrect',response.data)

    def test_tunnel_deletion_is_gated_until_backend_reports_safe_slot_retirement(self):
        csrf=self.login()
        response=self.post('/api/rpc/tunnel.action',json={'id':'0'*16,'action':'delete'},headers={'X-CSRF-Token':csrf})
        self.assertEqual(response.status_code,400)
        self.assertIn(b'maintenance',response.data)
        self.assertEqual([item.args[0] for item in self.rpc.call_args_list],['status.get'])

    def test_password_change_revokes_every_session(self):
        csrf = self.login()
        extra, _ = self.auth.create(authenticated=True)
        response = self.post('/api/password', json={'old': self.password, 'new': 'second-synthetic-password'}, headers={'X-CSRF-Token': csrf})
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self.auth.session(extra))
        self.assertEqual(self.get('/api/snapshot').status_code, 401)

    def test_private_request_failure_never_echoes_password_or_file(self):
        csrf = self.login()
        self.rpc.side_effect = RuntimeError('synthetic-private-content')
        with self.assertLogs('sluice.web', level='ERROR') as logs:
            response = self.post('/api/rpc/tunnel.import', json={'source': 'synthetic-private-content'}, headers={'X-CSRF-Token': csrf})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(b'synthetic-private-content', response.data)
        self.assertNotIn('synthetic-private-content', str(logs.output))


if __name__ == '__main__':
    unittest.main()
