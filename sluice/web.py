"""Unprivileged HTTPS management application backed by typed broker RPC."""
import hmac
import ipaddress
import json
import os
import time
import urllib.request
from pathlib import Path

from flask import Flask, g, jsonify, make_response, redirect, render_template, request
from werkzeug.exceptions import HTTPException

from . import topology as topology_module
from .auth import Auth
from .rpc import BrokerError, call
from .tv_apps import FORMAT as TV_FORMAT, TVApps, bundle
from .tv_delivery import TVDelivery, base_url as tv_base_url


OPERATIONS = {'config.get', 'status.get', 'tunnel.import', 'tunnel.update', 'tunnel.credentials',
              'tunnel.action', 'tunnel.test', 'tunnel.logs', 'profile.save', 'profile.delete',
              'profiles.import', 'client.save', 'client.delete', 'learning.list', 'learning.get',
              'learning.start', 'learning.stop', 'learning.delete', 'learning.apply',
              'diagnostics.get', 'diagnostics.dns', 'diagnostics.route', 'settings.save',
              'backup.export', 'backup.inspect', 'backup.restore'}
READ_ONLY = {'config.get', 'status.get', 'learning.list', 'learning.get', 'tunnel.logs', 'diagnostics.get'}
COOKIE = '__Host-sluice'


def create_app(state_path=None, rpc=None):
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=24 * 1024 * 1024, MAX_FORM_MEMORY_SIZE=256 * 1024,
                      MAX_FORM_PARTS=50, JSON_SORT_KEYS=False)
    state = Path(state_path or os.environ.get('SLUICE_WEB_STATE', '/var/lib/sluice/web'))
    auth = Auth(state / 'auth.sqlite3')
    tv_apps = TVApps(state / 'tv-apps.sqlite3')
    # Shared only with the separate TV delivery account (group sluice-tv).
    tv_state = Path(os.environ['SLUICE_TV_STATE']) if not state_path and os.environ.get('SLUICE_TV_STATE') else state / 'tv-delivery'
    delivery = TVDelivery(tv_state / 'sessions.sqlite3')
    app.config['TV_DELIVERY_AVAILABLE'] = None
    app.extensions['sluice_auth'] = auth
    rpc = rpc or call
    # Until the broker answers, only loopback may manage; the broker's validated
    # settings then define the permitted private networks.
    permitted = {'networks': [ipaddress.ip_network('127.0.0.0/8')], 'checked': 0}

    @app.before_request
    def security():
        if not app.testing and time.monotonic() - permitted['checked'] > 10:
            try:
                config = rpc('config.get')
                permitted['networks'] = [ipaddress.ip_network(value) for value in config['settings']['management_networks']] + [ipaddress.ip_network('127.0.0.0/8')]
            except (BrokerError, OSError):
                pass
            permitted['checked'] = time.monotonic()
        try:
            address = ipaddress.ip_address(request.remote_addr)
        except ValueError:
            return jsonify(error='Management source address unavailable'), 403
        if not any(address in network for network in permitted['networks']):
            return jsonify(error='Management is restricted to permitted local networks'), 403
        # Ignore forwarded headers: gunicorn terminates TLS directly.
        if not request.is_secure and not app.testing:
            return jsonify(error='HTTPS is required'), 400
        if request.path.startswith(('/api/tv-apps', '/api/tv-delivery')) and (request.content_length or 0) > 1024 * 1024:
            return jsonify(error='TV app request exceeds 1 MiB'), 413
        g.token = request.cookies.get(COOKIE, '')
        g.identity = auth.session(g.token)
        if request.endpoint == 'static':
            return
        if request.endpoint in ('login', 'login_submit'):
            if not g.identity:
                g.token, csrf = auth.create()
                g.identity = {'authenticated': False, 'csrf': csrf}
                g.new_cookie = True
        elif not g.identity or not g.identity['authenticated']:
            return (jsonify(error='Sign in required'), 401) if request.path.startswith('/api/') else redirect('/login')
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            supplied = request.headers.get('X-CSRF-Token') or request.form.get('csrf', '')
            if not g.identity or not isinstance(supplied, str) or not hmac.compare_digest(supplied, g.identity['csrf']):
                return jsonify(error='Security token expired. Reload this page and try again.'), 403

    @app.after_request
    def headers(response):
        response.headers.update({'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
                                 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
                                 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
                                 'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
        if getattr(g, 'new_cookie', False):
            response.set_cookie(COOKIE, g.token, secure=True, httponly=True, samesite='Strict', path='/', max_age=8 * 3600)
        return response

    @app.get('/login')
    def login():
        if g.identity['authenticated']:
            return redirect('/')
        return render_template('login.html', csrf=g.identity['csrf'])

    @app.post('/login')
    def login_submit():
        error = auth.login(request.form.get('username'), request.form.get('password'), request.remote_addr)
        if error:
            return render_template('login.html', csrf=g.identity['csrf'], error=error), 401
        auth.delete(g.token)
        g.token, _ = auth.create(authenticated=True)
        g.new_cookie = True
        return redirect('/')

    @app.post('/logout')
    def logout():
        auth.delete(g.token)
        response = redirect('/login')
        response.delete_cookie(COOKIE, path='/', secure=True, httponly=True, samesite='Strict')
        return response

    @app.get('/')
    def index():
        return render_template('index.html', csrf=g.identity['csrf'])

    @app.get('/api/snapshot')
    def snapshot():
        topology = topology_module.current()
        return jsonify(config=rpc('config.get'), status=rpc('status.get'), learning=rpc('learning.list'),
                       tv_apps=tv_apps.list(), tv_delivery=delivery_status(),
                       topology={'lan_cidr': topology['lan_cidr'], 'gateway': topology_module.gateway(topology),
                                 'wan_interface': topology['wan_interface'], 'lan_interface': topology['lan_interface']})

    def delivery_status():
        available = app.config['TV_DELIVERY_AVAILABLE']
        error = None
        if available is None:
            available = False
            if not app.testing:
                try:
                    # Local readiness must never go through environment proxies.
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(tv_base_url() + '/health', timeout=2) as response:
                        available = json.loads(response.read(256)) == {'ready': True}
                    if not available:
                        error = 'Unexpected TV-service health response'
                except (OSError, ValueError) as failure:
                    reason = getattr(failure, 'reason', failure)
                    error = type(reason).__name__
                    if getattr(reason, 'errno', None) is not None:
                        error += ' (errno ' + str(reason.errno) + ')'
                    app.logger.warning('TV delivery health unavailable: %s', error)
        return dict(delivery.status(), available=available, availability_error=error)

    @app.get('/api/tv-delivery')
    def tv_delivery_status():
        return jsonify(delivery_status())

    @app.post('/api/tv-delivery/start')
    def tv_delivery_start():
        if not delivery_status()['available']:
            raise ValueError('Gateway TV hosting is unavailable. A maintenance update is required.')
        value = request.get_json()
        if not isinstance(value, dict) or set(value) != {'app_id', 'client_mac'}:
            raise ValueError('Choose a launcher and a connected TV')
        client = next((item for item in rpc('status.get').get('clients', [])
                       if item.get('mac') == value['client_mac'] and item.get('connected')), None)
        if not client:
            raise ValueError('Selected TV is not currently connected to Sluice Wi-Fi')
        return jsonify(result=delivery.start(tv_apps.get(value['app_id']), client))

    @app.post('/api/tv-delivery/stop')
    def tv_delivery_stop():
        return jsonify(result=delivery.stop())

    @app.get('/api/tv-apps')
    def tv_list():
        return jsonify(format=TV_FORMAT, apps=tv_apps.list())

    @app.post('/api/tv-apps')
    def tv_save():
        return jsonify(result=tv_apps.save(request.get_json()))

    @app.post('/api/tv-apps/import')
    def tv_import():
        value = request.get_json()
        if request.content_length is None or request.content_length > 1024 * 1024:
            raise ValueError('TV app library exceeds 1 MiB')
        return jsonify(result=tv_apps.import_library(value))

    @app.post('/api/tv-apps/<identifier>/delete')
    def tv_delete(identifier):
        return jsonify(result=tv_apps.delete(identifier))

    @app.get('/api/tv-apps/<identifier>/bundle')
    def tv_bundle(identifier):
        response = make_response(bundle(tv_apps.get(identifier)))
        response.headers['Content-Type'] = 'application/zip'
        response.headers['Content-Disposition'] = 'attachment; filename="sluice-tv-' + identifier + '.zip"'
        return response

    @app.post('/api/rpc/<operation>')
    def operation(operation):
        if operation not in OPERATIONS:
            return jsonify(error='Unsupported operation'), 404
        arguments = request.get_json()
        if not isinstance(arguments, dict):
            raise ValueError('A JSON object is required')
        if operation == 'backup.inspect':
            # Authentication/decryption/schema checks need no root privileges.
            from .backups import inspect_backup
            return jsonify(result=inspect_backup(arguments))
        if operation == 'tunnel.action' and arguments.get('action') == 'delete':
            if not rpc('status.get').get('capabilities', {}).get('safe_tunnel_delete'):
                raise ValueError('Safe tunnel deletion is awaiting the next maintenance update. Stop the connection instead for now.')
        return jsonify(result=rpc(operation, arguments, timeout=75))

    @app.post('/api/vpn-import')
    def vpn_import():
        upload = request.files.get('file')
        if not upload:
            raise ValueError('Select a WireGuard or OpenVPN configuration file')
        source = upload.stream.read(1024 * 1024 + 1)
        if len(source) > 1024 * 1024:
            raise ValueError('VPN file exceeds 1 MiB')
        try:
            source = source.decode('utf-8-sig')
        except UnicodeDecodeError:
            raise ValueError('VPN configuration must be UTF-8 text') from None
        value = {key: request.form.get(key, '') for key in ('protocol', 'name', 'country', 'provider', 'username', 'password')}
        value['source'] = source
        return jsonify(result=rpc('tunnel.import', value, timeout=75))

    @app.post('/api/password')
    def password():
        value = request.get_json()
        if not isinstance(value, dict):
            raise ValueError('A JSON object is required')
        auth.change_password(value.get('old'), value.get('new'))
        return jsonify(result={'sign_in_required': True})

    @app.errorhandler(Exception)
    def errors(error):
        if isinstance(error, HTTPException):
            return jsonify(error=error.description), error.code
        if isinstance(error, (ValueError, BrokerError)):
            return jsonify(error=str(error)), 400
        # Never log request bodies, VPN files, passwords or backup passphrases.
        app.logger.error('Management request failed: %s', type(error).__name__)
        return jsonify(error='The appliance could not complete this request. Check Diagnostics.'), 503

    return app
