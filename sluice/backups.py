"""Pure, unprivileged validation of authenticated portable backups."""
import base64

from .config import validate_config
from .store import decrypt_backup
from .vpn_import import import_vpn


FORMAT = 'sluice-backup-1'
PROVIDER_FIELDS = {'protocol', 'source', 'username', 'password'}


def load_backup(arguments):
    """Decrypt and fully validate a backup; returns (config, providers, created_at)."""
    if not isinstance(arguments, dict):
        raise ValueError('A backup object is required')
    value = decrypt_backup(base64.b64decode(arguments.get('data', ''), validate=True), arguments.get('password'))
    if value.get('format') != FORMAT:
        raise ValueError('Unsupported backup format')
    config = validate_config(value.get('config'))
    providers = value.get('providers')
    if not isinstance(providers, dict) or set(providers) != {item['id'] for item in config['tunnels']}:
        raise ValueError('Backup provider records do not match its tunnel configuration')
    for tunnel in config['tunnels']:
        private = providers[tunnel['id']]
        if not isinstance(private, dict) or set(private) - PROVIDER_FIELDS or private.get('protocol') != tunnel['protocol']:
            raise ValueError('Invalid provider record')
        imported = import_vpn(tunnel['protocol'], private.get('source'))
        for key in ('username', 'password'):
            item = private.get(key, '')
            if not isinstance(item, str) or len(item) > 1024 or any(c in item for c in '\r\n\0'):
                raise ValueError('Backup contains invalid service credentials')
            if imported.needs_credentials and not item:
                raise ValueError('Backup contains invalid service credentials')
    return config, providers, value.get('created_at')


def inspect_backup(arguments):
    config, _, created_at = load_backup(arguments)
    return {'created_at': created_at, 'config': config, 'tunnels': len(config['tunnels']),
            'profiles': len(config['profiles']), 'validated': True,
            'note': 'Validated only; no live configuration was changed.'}
