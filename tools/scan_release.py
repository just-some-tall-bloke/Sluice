"""Release hygiene scanner (stdlib only). Reports file:line and category, never the value.

Checks tracked/candidate files for private keys, credential assignments,
WireGuard-like keys, personal paths, e-mail addresses, MAC addresses and binary
metadata. Deliberate synthetic fixtures are allow-listed below by exact file and
pattern so new findings still fail.

Optional: an untracked denylist (default .work/private-markers.txt, one literal
per line) lets maintainers check for household-specific values without ever
committing them. Its contents are never printed.

Usage: python tools/scan_release.py [--markers FILE] [paths...]
"""
import argparse
from pathlib import Path
import re
import struct
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {'.git', '.venv', '.work', '__pycache__', 'node_modules'}
TEXT_SUFFIXES = {'.py', '.js', '.cjs', '.css', '.html', '.md', '.txt', '.json', '.svg', '.yml', '.yaml', '.service',
                 '.toml', '.cfg', '.ini', '.sh', '', '.gitignore', '.gitattributes', '.example'}

PATTERNS = {
    'private-key-block': re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
    'wireguard-like-key': re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=(?![A-Za-z0-9+/])'),
    'credential-assignment': re.compile(r'(?i)\b(password|passwd|secret|token|api[_-]?key|psk|wpa_passphrase)\b\s*[:=]\s*[\'"][^\'"\s]{6,}[\'"]'),
    'email-address': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'),
    'windows-user-path': re.compile(r'(?i)\b[A-Z]:\\(Users|GH)\\'),
    'home-path': re.compile(r'/home/[a-z_][a-z0-9_-]*/'),
    'mac-address': re.compile(r'\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b'),
}

# Synthetic or protocol values that are intentionally present.
ALLOWED_MACS = {'00:11:22:33:44:55', 'ff:ff:ff:ff:ff:ff', '02:00:00:00:00:01', '02:00:00:00:00:02', '02:00:00:00:00:03'}
ALLOW = [
    ('tests/', 'credential-assignment'),               # synthetic test passwords
    ('tests/', 'wireguard-like-key'),                  # synthetic keys built from repeated bytes
    ('tools/scan_release.py', None),                   # this file documents the patterns
    ('docs/licenses/', 'email-address'),
]
ALLOWED_EMAIL = re.compile(r'(?i)@(example\.(com|org|net|invalid)|[a-z0-9.-]+\.invalid|users\.noreply\.github\.com)$')


def candidates(paths):
    if paths:
        for item in paths:
            path = Path(item)
            yield from (path.rglob('*') if path.is_dir() else [path])
        return
    try:
        listed = subprocess.run(['git', 'ls-files', '--cached', '--others', '--exclude-standard'], cwd=ROOT,
                                capture_output=True, text=True, check=True).stdout.splitlines()
        yield from (ROOT / name for name in listed)
    except (OSError, subprocess.CalledProcessError):
        yield from ROOT.rglob('*')


def allowed(relative, category):
    return any(relative.startswith(prefix) and (kind is None or kind == category) for prefix, kind in ALLOW)


def png_metadata(data):
    chunks, offset = [], 8
    while offset + 8 <= len(data):
        length, kind = struct.unpack('>I4s', data[offset:offset + 8])
        chunks.append(kind.decode('latin-1'))
        offset += 12 + length
    return [kind for kind in chunks if kind in ('tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME')]


def scan(paths, markers):
    findings = []
    for path in candidates(paths):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
            continue
        relative = path.resolve().relative_to(ROOT).as_posix() if path.resolve().is_relative_to(ROOT) else path.as_posix()
        data = path.read_bytes()
        if path.suffix.lower() in ('.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.pdf', '.zip', '.bin', '.fw', '.ovpn', '.conf', '.key', '.pem'):
            if path.suffix.lower() == '.png':
                for kind in png_metadata(data):
                    findings.append((relative, 0, 'image-metadata:' + kind))
            elif path.suffix.lower() in ('.ovpn', '.key', '.pem', '.fw', '.bin'):
                findings.append((relative, 0, 'forbidden-file-type'))
            elif path.suffix.lower() not in ('.png',):
                findings.append((relative, 0, 'unreviewed-binary'))
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and b'\0' in data[:4096]:
            findings.append((relative, 0, 'unreviewed-binary'))
            continue
        text = data.decode('utf-8', errors='replace')
        for number, line in enumerate(text.splitlines(), 1):
            for category, pattern in PATTERNS.items():
                for match in pattern.finditer(line):
                    value = match.group(0)
                    if category == 'mac-address' and value.lower() in ALLOWED_MACS:
                        continue
                    if category == 'email-address' and ALLOWED_EMAIL.search(value):
                        continue
                    if allowed(relative, category):
                        continue
                    findings.append((relative, number, category))
            lowered = line.lower()
            for index, marker in enumerate(markers):
                if marker.lower() in lowered:
                    findings.append((relative, number, f'private-marker#{index + 1}'))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--markers', default=str(ROOT / '.work' / 'private-markers.txt'))
    parser.add_argument('paths', nargs='*')
    arguments = parser.parse_args(argv)
    markers_path = Path(arguments.markers)
    markers = [line.strip() for line in markers_path.read_text(encoding='utf-8').splitlines()
               if line.strip() and not line.startswith('#')] if markers_path.exists() else []
    findings = scan(arguments.paths, markers)
    licence = ROOT / 'LICENSE.md'
    if not licence.exists():
        findings.append(('LICENSE.md', 0, 'licence-missing'))
    elif '<HOLDER NAME' in licence.read_text(encoding='utf-8').splitlines()[0]:
        findings.append(('LICENSE.md', 1, 'licence-holder-placeholder'))
    for relative, number, category in findings:
        print(f'{relative}:{number}: {category}')
    print(f'{len(findings)} finding(s); {len(markers)} private marker(s) checked' +
          ('' if markers else ' (no local denylist present)'))
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
