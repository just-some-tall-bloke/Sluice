import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from sluice.tv_delivery import ADDRESS, TVDelivery, DeliveryDenied, DeliveryLimited, create_delivery_app
from sluice.web import COOKIE, create_app


def app_record(**change):
    return dict({'id': 'sl-'+'b'*24, 'name': 'Synthetic app', 'kind': 'hosted',
                 'url': 'https://example.invalid/tv'}, **change)


CLIENT = {'ip': '192.168.50.150', 'mac': '00:11:22:33:44:55', 'connected': True, 'hostname': 'Synthetic TV'}


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.now = 10000
        self.delivery = TVDelivery(Path(self.directory.name)/'sessions.sqlite3', clock=lambda: self.now)

    def tearDown(self):
        self.directory.cleanup()

    def test_snapshot_is_persistent_single_session_and_revocable(self):
        app = app_record()
        first = self.delivery.start(app, CLIENT)
        app['url'] = 'https://other.invalid/'
        self.assertEqual(self.delivery.access(first['code'], CLIENT['ip'])['url'], 'https://example.invalid/tv')
        other = TVDelivery(self.delivery.path, clock=lambda: self.now)
        self.assertEqual(other.status(), first)
        second = self.delivery.start(app_record(name='Second app'), CLIENT)
        self.assertEqual(other.status()['app_name'], 'Second app')
        self.delivery.stop()
        with self.assertRaises(DeliveryDenied):
            self.delivery.access(second['code'], CLIENT['ip'])
        self.assertFalse(other.status()['active'])

    def test_expiry_and_backward_clock_fail_closed(self):
        session = self.delivery.start(app_record(), CLIENT)
        self.now += 599
        self.assertEqual(self.delivery.access(session['code'], CLIENT['ip'])['name'], 'Synthetic app')
        self.now += 1
        with self.assertRaises(DeliveryDenied):
            self.delivery.access(session['code'], CLIENT['ip'])
        session = self.delivery.start(app_record(), CLIENT)
        self.now -= 1
        self.assertFalse(self.delivery.status()['active'])

    def test_client_binding_and_persistent_attempt_limit(self):
        session = self.delivery.start(app_record(), CLIENT)
        with self.assertRaises(DeliveryDenied):
            self.delivery.access(session['code'], '192.168.50.185')
        for code in ['é','123','00000000','a'*100] * 3:
            try:
                self.delivery.access(code, CLIENT['ip'])
            except DeliveryDenied:
                pass
        other = TVDelivery(self.delivery.path, clock=lambda: self.now)
        with self.assertRaises(DeliveryLimited):
            other.access(session['code'], CLIENT['ip'])
        self.now += 60
        self.assertEqual(other.access(session['code'], CLIENT['ip'])['name'], 'Synthetic app')
        for ip in ['192.168.0.2', '192.168.50.1', '192.168.50.0', '192.168.50.255', '::1']:
            with self.assertRaises(ValueError):
                self.delivery.start(app_record(), dict(CLIENT, ip=ip))

    def test_http_service_has_no_admin_or_write_routes_and_checks_every_asset(self):
        session = self.delivery.start(app_record(name='</script>'), CLIENT)
        app = create_delivery_app(delivery=self.delivery)
        app.testing = True
        client = app.test_client()
        def get(path, ip=CLIENT['ip'], host=ADDRESS):
            return client.get(path, base_url='http://'+host, environ_overrides={'REMOTE_ADDR': ip})
        self.assertEqual(get('/').status_code, 200)
        self.assertNotIn(b'</script>', get('/').data)
        self.assertEqual(get('/', ip='192.168.0.2').status_code, 403)
        self.assertEqual(get('/', host='rebinding.invalid').status_code, 403)
        self.assertEqual(get('/login').status_code, 404)
        self.assertEqual(get('/api/snapshot').status_code, 404)
        self.assertEqual(client.post('/', base_url='http://'+ADDRESS, environ_overrides={'REMOTE_ADDR': CLIENT['ip']}).status_code, 405)
        prefix = '/'+session['code']+'/'
        self.assertEqual(get(prefix).status_code, 200)
        response = get(prefix+'app.js')
        self.assertNotIn(b'</script>', response.data)
        self.assertIn(b'http://192.168.50.1:8088/icon.png', response.data)
        self.assertIn("connect-src 'self'", response.headers['Content-Security-Policy'])
        self.assertEqual(get(prefix+'ready').json, {'ready': True})
        self.assertEqual(get(prefix+'installer.js').status_code, 200)
        self.assertEqual(get(prefix+'auth.sqlite3').status_code, 404)
        self.assertEqual(get(prefix+'app.js', ip='192.168.50.185').status_code, 404)
        self.assertEqual(get('/go?code='+session['code']).status_code, 302)
        self.now += 600
        self.assertEqual(get(prefix+'app.js').status_code, 404)
        self.assertEqual(get('/icon.png').status_code, 200)
        self.assertEqual(get('/icons/vidio-v1.png').status_code, 404)
        self.assertEqual(get('/icons/../../web.py').status_code, 404)


class DeliveryManagementTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.rpc = Mock(return_value={'clients': [CLIENT]})
        self.app = create_app(self.directory.name, self.rpc)
        self.app.testing = True
        self.app.config['TV_DELIVERY_AVAILABLE'] = True
        self.client = self.app.test_client()

    def tearDown(self):
        self.directory.cleanup()

    def post(self, path, **kwargs):
        return self.client.post(path, base_url='https://localhost', **kwargs)

    def test_authenticated_start_requires_csrf_current_client_and_local_library(self):
        self.assertEqual(self.post('/api/tv-delivery/start', json={}).status_code, 401)
        token, csrf = self.app.extensions['sluice_auth'].create(authenticated=True)
        self.client.set_cookie(COOKIE, token, domain='localhost')
        self.assertEqual(self.post('/api/tv-delivery/start', json={}).status_code, 403)
        headers = {'X-CSRF-Token': csrf}
        record = self.post('/api/tv-apps', json=app_record(id=''), headers=headers).json['result']
        value = {'app_id': record['id'], 'client_mac': CLIENT['mac']}
        response = self.post('/api/tv-delivery/start', json=value, headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['result']['client']['ip'], CLIENT['ip'])
        self.assertTrue(self.client.get('/api/tv-delivery', base_url='https://localhost').json['active'])
        self.assertEqual(self.post('/api/tv-delivery/stop', json={}, headers=headers).status_code, 200)
        for change in [{'client_mac':'ff:ff:ff:ff:ff:ff'}, {'app_id':'sl-'+'f'*24}]:
            self.assertEqual(self.post('/api/tv-delivery/start', json=dict(value, **change), headers=headers).status_code, 400)
        self.app.config['TV_DELIVERY_AVAILABLE'] = False
        self.assertEqual(self.post('/api/tv-delivery/start', json=value, headers=headers).status_code, 400)
        self.assertEqual(set(call.args[0] for call in self.rpc.call_args_list), {'status.get'})

    def test_delivery_health_permission_failure_does_not_break_management_snapshot(self):
        self.app.testing = False
        self.app.config['TV_DELIVERY_AVAILABLE'] = None
        self.rpc.side_effect = lambda op: ({'settings': {'management_networks': ['192.168.0.0/24']}}
                                         if op == 'config.get' else [] if op == 'learning.list' else {})
        token, _ = self.app.extensions['sluice_auth'].create(authenticated=True)
        self.client.set_cookie(COOKIE, token, domain='localhost')
        opener = Mock()
        opener.open.side_effect = PermissionError('synthetic denial')
        with patch('sluice.web.urllib.request.build_opener', return_value=opener):
            response = self.client.get('/api/snapshot', base_url='https://localhost')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json['tv_delivery']['available'])
        self.assertIn('PermissionError', response.json['tv_delivery']['availability_error'])
