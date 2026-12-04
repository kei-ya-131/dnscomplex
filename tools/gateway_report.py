#!/usr/bin/env python3
"""Send a small read-only snapshot from an enrolled dnscomplex gateway."""
from argparse import ArgumentParser
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import ssl
import stat
import time
from urllib.parse import urlsplit

GATEWAY_ROLES = ('standalone', 'primary', 'standby', 'edge', 'unknown')
ROLE_ALIASES = {'single': 'standalone', 'secondary': 'standby'}


def bounded_file(path, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or private and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError('invalid file type or credential permissions')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('input exceeds its size limit')
        return data


def read_evidence(path):
    if path is None:
        return {}
    try:
        value = json.loads(bounded_file(path, 256 * 1024))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def report(snapshot_path, evidence_path, site, gateway, role, version, *, now=None):
    now = time.time() if now is None else now
    role = ROLE_ALIASES.get(role, role)
    if role not in GATEWAY_ROLES:
        raise ValueError('invalid gateway role')
    raw = read_evidence(snapshot_path).get('health')
    health = raw if isinstance(raw, dict) else {}
    sampled_at = health.get('sampled_at')
    status = health.get('status')
    if (type(sampled_at) not in (int, float) or not 0 <= now - sampled_at <= 105
            or status not in ('healthy', 'degraded', 'unhealthy') or not health.get('checks')):
        status = 'unknown'
        sampled_at = now
    evidence = read_evidence(evidence_path)
    completed = evidence.get('completed_at')
    if evidence.get('status') != 'PASS' or type(completed) not in (int, float) or not 0 <= now - completed <= 300:
        completed = None
    return {'site': site, 'gateway': gateway, 'role': role, 'version': version,
            'health': status, 'sampled_at': sampled_at, 'evidence_at': completed, 'diff': {}}


def endpoint(value):
    url = urlsplit(value)
    if (url.scheme != 'https' or not url.hostname or url.username is not None or url.password is not None
            or url.path not in ('', '/') or url.query or url.fragment):
        raise ValueError('controller must be an HTTPS origin without embedded credentials')
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError('invalid controller port')
    return url.geturl().rstrip('/') + '/api/gateways/report'


def send(data, controller, token_file, ca_file=None):
    url = urlsplit(endpoint(controller))
    token = bounded_file(token_file, 256, private=True).decode('ascii').strip()
    if not 32 <= len(token) <= 256 or any(not (character.isalnum() or character in '-_') for character in token):
        raise ValueError('invalid enrolled gateway credential')
    tls = ssl.create_default_context(cafile=ca_file)
    connection = HTTPSConnection(url.hostname, url.port or 443, timeout=5, context=tls)
    try:
        connection.request('POST', url.path, json.dumps(data),
                           headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f'controller rejected report with HTTP {response.status}')
        response.read(65536)
    finally:
        connection.close()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path, default=Path('/run/dnscomplex/metrics.json'))
    parser.add_argument('--evidence', type=Path)
    parser.add_argument('--site', required=True)
    parser.add_argument('--gateway', required=True)
    parser.add_argument('--role', choices=(*GATEWAY_ROLES, *ROLE_ALIASES), required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--controller')
    parser.add_argument('--token-file', type=Path)
    parser.add_argument('--ca-file')
    args = parser.parse_args()
    if bool(args.controller) != bool(args.token_file):
        parser.error('controller and private token file must be supplied together')
    data = report(args.snapshot, args.evidence, args.site, args.gateway, args.role, args.version)
    if args.controller:
        try:
            send(data, args.controller, args.token_file, args.ca_file)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    print(json.dumps(data, ensure_ascii=False))


if __name__ == '__main__':
    main()
