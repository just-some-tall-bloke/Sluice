"""Unprivileged TV launcher library; never contacts or configures a television."""
from contextlib import contextmanager
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from urllib.parse import urlsplit
import zipfile


FORMAT = 'sluice-tv-apps-1'
ID = re.compile(r'sl-[0-9a-f]{24}\Z')
FIELDS = {'id', 'name', 'kind', 'url', 'icon_url', 'source_url', 'notes'}


def text(value, limit, label, required=False):
    if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 and c != '\n' for c in value):
        raise ValueError('Invalid ' + label)
    value = value.strip()
    if required and not value:
        raise ValueError(label + ' is required')
    return value


def web_url(value, label, required=False):
    value = text(value, 2048, label, required)
    if not value:
        return ''
    try:
        parts = urlsplit(value)
        if (parts.scheme not in ('http', 'https') or not parts.hostname or parts.username is not None
                or parts.password is not None or any(c.isspace() for c in value) or '\\' in value):
            raise ValueError
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise ValueError
        host = parts.hostname
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host = host.encode('idna').decode('ascii')
            if not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                       for label in host.rstrip('.').split('.')):
                raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError(label + ' must be an HTTP(S) URL without embedded credentials') from None
    return value


def validate(value):
    if not isinstance(value, dict) or set(value) - FIELDS:
        raise ValueError('Unsupported TV app fields')
    identifier = value.get('id', '')
    if not isinstance(identifier, str) or not ID.fullmatch(identifier):
        raise ValueError('Invalid Sluice launcher ID')
    if value.get('kind') not in ('hosted', 'website'):
        raise ValueError('Choose a hosted TV app or website/PWA shortcut')
    return {'id': identifier, 'name': text(value.get('name'), 100, 'App name', True),
            'kind': value['kind'], 'url': web_url(value.get('url'), 'Launch URL', True),
            'icon_url': web_url(value.get('icon_url', ''), 'Icon URL'),
            'source_url': web_url(value.get('source_url', ''), 'Source URL'),
            'notes': text(value.get('notes', ''), 2000, 'Notes')}


class TVApps:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.database() as db:
            db.execute('CREATE TABLE IF NOT EXISTS apps (id TEXT PRIMARY KEY, data TEXT NOT NULL)')
        os.chmod(self.path, 0o600)

    @contextmanager
    def database(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            with db:
                yield db
        finally:
            db.close()

    def list(self):
        with self.database() as db:
            return sorted((json.loads(row[0]) for row in db.execute('SELECT data FROM apps')),
                          key=lambda item: item['name'].casefold())

    def get(self, identifier):
        with self.database() as db:
            row = db.execute('SELECT data FROM apps WHERE id=?', (identifier,)).fetchone()
        if not row:
            raise ValueError('TV launcher not found')
        return json.loads(row[0])

    def save(self, value):
        if not isinstance(value, dict):
            raise ValueError('A TV app object is required')
        value = dict(value)
        new = not value.get('id')
        if new:
            value['id'] = 'sl-' + secrets.token_hex(12)
        value = validate(value)
        with self.database() as db:
            db.execute('BEGIN IMMEDIATE')
            if not new and not db.execute('SELECT 1 FROM apps WHERE id=?', (value['id'],)).fetchone():
                raise ValueError('TV launcher not found')
            self.write(db, [value])
        return value

    @staticmethod
    def write(db, values):
        current = {row[0] for row in db.execute('SELECT id FROM apps')}
        if len(current | {item['id'] for item in values}) > 100:
            raise ValueError('The TV library supports at most 100 launchers')
        db.executemany('INSERT OR REPLACE INTO apps VALUES(?,?)',
                       [(item['id'], json.dumps(item, ensure_ascii=True)) for item in values])

    def import_library(self, value):
        if not isinstance(value, dict) or set(value) != {'format', 'apps'} or value['format'] != FORMAT:
            raise ValueError('Unsupported TV app library format')
        apps = value['apps']
        if not isinstance(apps, list) or len(apps) > 100:
            raise ValueError('Import at most 100 launchers')
        apps = [validate(item) for item in apps]
        if len({item['id'] for item in apps}) != len(apps):
            raise ValueError('Duplicate launcher IDs in import')
        with self.database() as db:
            db.execute('BEGIN IMMEDIATE')
            self.write(db, apps)
        return {'imported': len(apps)}

    def delete(self, identifier):
        with self.database() as db:
            if not db.execute('DELETE FROM apps WHERE id=?', (identifier,)).rowcount:
                raise ValueError('TV launcher not found')
        return {'deleted': True}


def bundle(app):
    """Portable assets only: no server, credentials, DNS override or remote queue."""
    app = validate(app)
    root = Path(__file__).parent / 'tv_installer'
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name in ('index.html', 'installer.js', 'style.css', 'README.txt', 'icon.png'):
            archive.writestr(name, (root / name).read_bytes())
        # JSON remains data, even when names contain script markup or separators.
        data = json.dumps(app, ensure_ascii=True).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
        archive.writestr('app.js', 'window.SLUICE_TV_APP = ' + data + ';\n')
        archive.writestr('launcher.json', json.dumps({'format': FORMAT, 'apps': [app]}, indent=2))
    return output.getvalue()
