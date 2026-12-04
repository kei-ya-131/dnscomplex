#!/usr/bin/env python3
"""Local immutable secret references for dnscomplex configuration and recovery."""
import argparse
import hmac
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import sys
import tempfile


SECRET_KEYS = frozenset({
    'AI_IPSEC_USERNAME', 'AI_IPSEC_PASSWORD', 'CN_IPSEC_USERNAME',
    'CN_IPSEC_PASSWORD', 'DNSCOMPLEX_WEB_PASSWORD', 'AI_XRAY_URI',
    'CN_XRAY_URI', 'AI_XRAY_OUTBOUND_JSON', 'CN_XRAY_OUTBOUND_JSON',
})
REFERENCE = re.compile(r'secret://([A-Z][A-Z0-9_]*)/([a-f0-9]{32})\Z')
MAX_SECRET_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 2 * 1024 * 1024


class SecretError(ValueError):
    """Messages identify the invalid field or boundary, never secret values."""


def parse_literal_config(text):
    lexer = shlex.shlex(text, posix=True)
    lexer.whitespace_split = True
    result = {}
    try:
        for token in lexer:
            key, separator, value = token.partition('=')
            if not separator or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key):
                raise SecretError('configuration contains an invalid assignment')
            result[key] = value
    except ValueError:
        raise SecretError('configuration contains invalid literal quoting') from None
    return result


def _read_config_text(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CONFIG_BYTES:
                raise SecretError('configuration must be a bounded regular file')
            text = source.read(MAX_CONFIG_BYTES + 1)
        if len(text) > MAX_CONFIG_BYTES:
            raise SecretError('configuration exceeds the size limit')
        return text.decode('utf-8')
    except (OSError, UnicodeError):
        raise SecretError('configuration cannot be safely read') from None


def read_config(path):
    return parse_literal_config(_read_config_text(path))

def _store_directory(path, *, create=False):
    path = Path(path)
    try:
        if create:
            path.mkdir(mode=0o700, parents=False, exist_ok=True)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            os.close(fd)
            raise SecretError('secret store must be an owner-only directory')
        return fd
    except OSError:
        raise SecretError('secret store cannot be safely opened') from None


def _reference(key, value):
    match = REFERENCE.fullmatch(value) if isinstance(value, str) else None
    if not match or match[1] != key or key not in SECRET_KEYS:
        raise SecretError('secret reference does not match its field')
    return f'{key}-{match[2]}.secret'


def resolve_value(store, key, value):
    if not isinstance(value, str):
        raise SecretError('secret must be literal text')
    if not value.startswith('secret://'):
        return value
    filename = _reference(key, value)
    directory = _store_directory(store)
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > MAX_SECRET_BYTES):
                raise SecretError('secret must be an owned private regular file')
            raw = source.read(MAX_SECRET_BYTES + 1)
        if len(raw) > MAX_SECRET_BYTES or b'\0' in raw:
            raise SecretError('secret content exceeds its format boundary')
        return raw.decode('utf-8')
    except (OSError, UnicodeError):
        raise SecretError('secret reference cannot be safely resolved') from None
    finally:
        os.close(directory)


def resolve_config(values, store):
    return {key: resolve_value(store, key, value) if key in SECRET_KEYS else value
            for key, value in values.items()}


def persist_value(store, key, value, previous=''):
    if key not in SECRET_KEYS or not isinstance(value, str):
        raise SecretError('unsupported secret field')
    if value.startswith('secret://'):
        resolve_value(store, key, value)
        return value
    raw = value.encode('utf-8')
    if len(raw) > MAX_SECRET_BYTES or b'\0' in raw:
        raise SecretError('secret content exceeds its format boundary')
    if not value:
        return ''
    if previous.startswith('secret://'):
        old = resolve_value(store, key, previous)
        if hmac.compare_digest(raw, old.encode('utf-8')):
            return previous
    directory = _store_directory(store, create=True)
    try:
        identity = secrets.token_hex(16)
        reference = f'secret://{key}/{identity}'
        filename = _reference(key, reference)
        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=directory)
        try:
            with os.fdopen(fd, 'wb') as destination:
                destination.write(raw)
                destination.flush()
                os.fsync(destination.fileno())
            os.fsync(directory)
        except BaseException:
            os.unlink(filename, dir_fd=directory)
            raise
        return reference
    except OSError:
        raise SecretError('secret could not be privately persisted') from None
    finally:
        os.close(directory)


def migrate_config(config, store, previous=None):
    config = Path(config)
    text = _read_config_text(config)
    values = parse_literal_config(text)
    old = read_config(previous) if previous is not None and Path(previous).exists() else {}
    temporary = None
    published = False
    created = []
    try:
        for key in SECRET_KEYS.intersection(values):
            original = values[key]
            reference = persist_value(store, key, original, old.get(key, ''))
            if reference and not original.startswith('secret://') and reference != old.get(key):
                created.append(_reference(key, reference))
            values[key] = reference
        lines = text.splitlines(keepends=True)
        rewritten = []
        index = 0
        while index < len(lines):
            block = lines[index]
            match = re.match(r'([A-Za-z_][A-Za-z0-9_]*)=', block)
            index += 1
            if match:
                while True:
                    try:
                        shlex.split(block, comments=True)
                        break
                    except ValueError:
                        if index >= len(lines):
                            raise SecretError('configuration contains invalid literal quoting') from None
                        block += lines[index]
                        index += 1
                key = match[1]
                if key in SECRET_KEYS:
                    value = values[key].replace("'", "'\\''")
                    block = f"{key}='{value}'\n"
            rewritten.append(block)
        fd, temporary = tempfile.mkstemp(dir=config.parent, prefix='.secret-config-')
        with os.fdopen(fd, 'w', encoding='utf-8') as destination:
            destination.write(''.join(rewritten))
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(temporary, config)
        published = True
        parent = os.open(config.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
        if created and not published:
            directory = _store_directory(store)
            try:
                for filename in created:
                    os.unlink(filename, dir_fd=directory)
                os.fsync(directory)
            finally:
                os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('migrate', 'resolve-shell'))
    parser.add_argument('--store', required=True)
    parser.add_argument('--config')
    parser.add_argument('--previous')
    args = parser.parse_args()
    try:
        if args.command == 'migrate':
            if not args.config:
                raise SecretError('configuration path is required')
            migrate_config(args.config, args.store, args.previous)
        else:
            parts = sys.stdin.buffer.read(MAX_CONFIG_BYTES + 1).split(b'\0')
            if len(parts) % 2 != 1 or parts[-1] != b'':
                raise SecretError('invalid secret input framing')
            values = {}
            for index in range(0, len(parts) - 1, 2):
                key, value = parts[index].decode('ascii'), parts[index + 1].decode('utf-8')
                if key not in SECRET_KEYS or key in values:
                    raise SecretError('invalid secret input field')
                values[key] = value
            resolved = resolve_config(values, args.store)
            for key, value in resolved.items():
                print(f'{key}={shlex.quote(value)}')
    except (SecretError, OSError, UnicodeError):
        print('secret configuration unavailable or unsafe', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
