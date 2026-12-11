"""Input checks and original narrow credential rules for local hooks."""
import json
import re
import sys
from urllib.parse import unquote

PATTERN = re.compile(
    r'gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|'
    r'(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}|'
    r'sk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}|[sr]k_live_[A-Za-z0-9]{24,}|'
    r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----')


def event():
    raw = sys.stdin.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError('Event too large')
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError('Event must be an object')
    return value


def text(value):
    if not isinstance(value, str):
        raise ValueError('Text required')
    return value


def normalized(value):
    for _ in range(3):
        value = unquote(value)
        value = value.replace('\\\\', '\\')
        value = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), value)
    return value


def deny(message):
    print('Blocked: ' + message, file=sys.stderr)
    return 2
