"""Short-lived TV delivery, separate from authenticated management and routing."""
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import time

from . import topology as topology_module
from .tv_apps import TVApps, validate


def address():
    topology = topology_module.current()
    return f"{topology_module.gateway(topology)}:{topology['tv_delivery_port']}"


def base_url():
    return 'http://' + address()


def network():
    return topology_module.lan(topology_module.current())


def __getattr__(name):
    # Read-only compatibility accessors; values always follow the topology.
    values = {'ADDRESS': address, 'BASE_URL': base_url, 'NETWORK': network}
    if name in values:
        return values[name]()
    raise AttributeError(name)

ASSETS = {'index.html': 'text/html', 'installer.js': 'text/javascript',
          'style.css': 'text/css', 'app.js': 'text/javascript', 'icon.png': 'image/png', 'ready': 'application/json'}
ROOT = Path(__file__).parent / 'tv_installer'


class DeliveryDenied(ValueError):
    pass


class DeliveryLimited(DeliveryDenied):
    pass


def client_ip(value):
    try:
        ip = ipaddress.IPv4Address(value)
        lan = network()
        gateway = ipaddress.IPv4Address(topology_module.gateway(topology_module.current()))
        if ip not in lan or ip in (lan.network_address, lan.broadcast_address, gateway):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError('Select a TV with a current Sluice Wi-Fi address') from None
    return str(ip)


class TVDelivery(TVApps):
    # Reuse only the private, transactional SQLite connection helper.
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        with self.database() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS delivery
                  (id INTEGER PRIMARY KEY CHECK(id=1), code TEXT NOT NULL, data TEXT NOT NULL,
                   created REAL NOT NULL, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts (ip TEXT PRIMARY KEY, start REAL NOT NULL, count INTEGER NOT NULL);
            ''')
        # Group-shared between the management web UID and the TV delivery UID;
        # it holds only short-lived codes and launcher metadata, never credentials.
        if getattr(os, 'getuid', None) is None or self.path.stat().st_uid == os.getuid():
            os.chmod(self.path, 0o660)

    def active(self, db, now):
        row = db.execute('SELECT code,data,created,expires FROM delivery WHERE id=1').fetchone()
        if row and row[2] <= now < row[3]:
            return row
        db.execute('DELETE FROM delivery')
        return None

    def status(self):
        with self.database() as db:
            db.execute('BEGIN IMMEDIATE')
            row = self.active(db, self.clock())
        if not row:
            return {'active': False, 'base_url': base_url()}
        value = json.loads(row[1])
        return {'active': True, 'base_url': base_url(), 'code': row[0], 'url': base_url() + '/' + row[0] + '/',
                'expires_at': row[3], 'app_id': value['app']['id'], 'app_name': value['app']['name'],
                'client': value['client']}

    def start(self, app, client):
        app = validate(app)
        ip = client_ip(client.get('ip'))
        mac = client.get('mac', '')
        if not isinstance(mac, str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
            raise ValueError('Invalid TV MAC address')
        label = str(client.get('name') or client.get('hostname') or mac)[:100]
        code = f'{secrets.randbelow(100000000):08d}'
        now = self.clock()
        data = {'app': app, 'client': {'ip': ip, 'mac': mac, 'name': label}}
        with self.database() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT OR REPLACE INTO delivery VALUES(1,?,?,?,?)',
                       (code, json.dumps(data), now, now + 600))
            # Keep failed-attempt throttling when a session is renewed.
        return self.status()

    def stop(self):
        with self.database() as db:
            db.execute('DELETE FROM delivery')
        return {'active': False, 'base_url': base_url()}

    def access(self, code, ip):
        """Every asset checks the code, selected address and expiry afresh."""
        ip = client_ip(ip)
        now = self.clock()
        denied = False
        limited = False
        data = None
        with self.database() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM attempts WHERE start>? OR start<=?', (now, now - 60))
            attempts = db.execute('SELECT count FROM attempts WHERE ip=?', (ip,)).fetchone()
            limited = bool(attempts and attempts[0] >= 10)
            row = self.active(db, now)
            if row:
                data = json.loads(row[1])
            if limited:
                pass
            elif (not row or not isinstance(code, str) or not re.fullmatch(r'[0-9]{8}', code)
                  or not hmac.compare_digest(code, row[0])
                  or ip != data['client']['ip']):
                denied = True
                db.execute('INSERT INTO attempts VALUES(?,?,1) ON CONFLICT(ip) DO UPDATE SET count=count+1', (ip, now))
        # Raise after commit, so failed attempts and expiry cleanup persist.
        if limited:
            raise DeliveryLimited('Too many attempts. Wait one minute.')
        if denied:
            raise DeliveryDenied('Installation page unavailable. Check the code or start a new session.')
        return data['app']


def create_delivery_app(state_path=None, delivery=None):
    from flask import Flask, Response, abort, redirect, request
    from werkzeug.routing import BaseConverter

    app = Flask(__name__, static_folder=None)
    class CodeConverter(BaseConverter):
        regex = r'[0-9]{8}'
    app.url_map.converters['tvcode'] = CodeConverter
    state = Path(state_path or os.environ.get('SLUICE_TV_STATE', '/var/lib/sluice/tv-delivery'))
    delivery = delivery or TVDelivery(state / 'sessions.sqlite3')

    expected_host = address()

    @app.before_request
    def restrict():
        # Never trust forwarded addresses or serve the management app here.
        try:
            address = ipaddress.IPv4Address(request.remote_addr)
        except (ValueError, TypeError):
            abort(403)
        if address not in network() or request.host != expected_host:
            abort(403)

    @app.after_request
    def headers(response):
        response.headers.update({'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
            'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
            'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
        return response

    @app.get('/')
    def home():
        return Response('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sluice TV installation</title><link rel="stylesheet" href="/style.css"></head><body><main><p class="eyebrow">SLUICE · TV APPS</p><h1>Open your installation page</h1><p>Start a TV installation session from Sluice management on your phone or PC. Enter its eight-digit code here.</p><form method="get" action="/go"><label>Installation code <input name="code" inputmode="numeric" pattern="[0-9]{8}" maxlength="8" autocomplete="off" required autofocus></label><button>Open installation page</button></form><p>No administrator password is needed here. Opening the page does not install anything.</p></main></body></html>''', mimetype='text/html')

    @app.get('/health')
    def health():
        return {'ready': True}

    @app.get('/style.css')
    def style():
        return Response((ROOT / 'style.css').read_bytes(), mimetype='text/css')

    @app.get('/icon.png')
    def icon():
        # Stable, non-sensitive fallback icon remains reachable after session expiry.
        return Response((ROOT / 'icon.png').read_bytes(), mimetype='image/png')

    @app.get('/go')
    def go():
        code = request.args.get('code', '')
        authorized(code)
        return redirect('/' + code + '/')

    def authorized(code):
        try:
            return delivery.access(code, request.remote_addr)
        except DeliveryLimited:
            abort(429)
        except ValueError:
            abort(404)

    @app.get('/<tvcode:code>/')
    def index(code):
        return asset(code, 'index.html')

    @app.get('/<tvcode:code>/<name>')
    def asset(code, name):
        value = authorized(code)
        if not re.fullmatch(r'[0-9]{8}', code) or name not in ASSETS:
            abort(404)
        if name == 'app.js':
            if not value['icon_url']:
                value['icon_url'] = base_url() + '/icon.png'
            source = json.dumps(value, ensure_ascii=True).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
            data = 'window.SLUICE_TV_APP = ' + source + ';\nwindow.SLUICE_TV_SESSION = true;\n'
        elif name == 'ready':
            data = '{"ready":true}\n'
        else:
            data = (ROOT / name).read_bytes()
        return Response(data, mimetype=ASSETS[name])

    return app
