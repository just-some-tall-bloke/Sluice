"""Atomic private state and encrypted configuration backups."""
import base64
import gzip
import json
import os
from pathlib import Path
import secrets
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(data.encode('utf-8') if isinstance(data, str) else data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.replace(temporary, path)
        if os.name != 'posix':
            return
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_json(path, value, mode=0o600):
    atomic_write(path, json.dumps(value, indent=2, ensure_ascii=True) + '\n', mode)


BACKUP_HEADER = b'Sluice encrypted backup v1\n'


def backup_key(password, salt):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise ValueError('Backup passphrase must contain 12–256 characters')
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))


def encrypt_backup(value, password):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    plain = json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
    if len(plain) > 16 * 1024 * 1024:
        raise ValueError('Backup exceeds the appliance size limit')
    ciphertext = AESGCM(backup_key(password, salt)).encrypt(nonce, gzip.compress(plain), BACKUP_HEADER)
    return BACKUP_HEADER + salt + nonce + ciphertext


def decrypt_backup(value, password):
    if not isinstance(value, bytes) or not value.startswith(BACKUP_HEADER) or len(value) > 16 * 1024 * 1024:
        raise ValueError('Unsupported or oversized Sluice backup')
    payload = value[len(BACKUP_HEADER):]
    if len(payload) < 44:
        raise ValueError('Truncated backup')
    salt, nonce, ciphertext = payload[:16], payload[16:28], payload[28:]
    try:
        compressed = AESGCM(backup_key(password, salt)).decrypt(nonce, ciphertext, BACKUP_HEADER)
        import io
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as archive:
            plain = archive.read(16 * 1024 * 1024 + 1)
        if len(plain) > 16 * 1024 * 1024:
            raise ValueError('Expanded backup exceeds the size limit')
        value = json.loads(plain)
        if not isinstance(value, dict):
            raise ValueError('Unsupported backup schema')
        if value.get('backup_version') != 1:
            raise ValueError('Unsupported backup schema')
        return value
    except Exception:
        raise ValueError('Backup authentication or content validation failed') from None
