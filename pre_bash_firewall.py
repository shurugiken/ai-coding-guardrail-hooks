"""Deny common catastrophic shell commands. Never execute input."""
import re
import sys
from guard_common import deny, event, text


def main():
    try:
        payload = event().get('tool_input', {})
        if not isinstance(payload, dict):
            raise ValueError('Invalid input')
        command = text(payload.get('command', ''))
        # Conservative text checks intentionally include quoted command examples.
        flat = command.replace('"', '').replace("'", '')
        if re.search(r':\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:', flat):
            return deny('fork bomb pattern detected.')
        if re.search(r'\bmkfs(?:\.|\s)|\bdd\b[^;\n]*\bof=/dev/', flat):
            return deny('disk overwrite pattern detected.')
        for segment in re.split(r'[;\n&|]', flat):
            tokens = segment.split()
            if 'rm' in tokens:
                arguments = tokens[tokens.index('rm') + 1:]
                recursive = any(t == '--recursive' or re.fullmatch(r'-[A-Za-z]*[rR][A-Za-z]*', t) for t in arguments)
                roots = ('/', '/*', '~', '~/*', '$HOME', '$HOME/*', '${HOME}', '${HOME}/*')
                if recursive and any(t in roots for t in arguments):
                    return deny('recursive removal of root or home detected.')
            if 'git' in tokens and 'push' in tokens:
                arguments = tokens[tokens.index('push') + 1:]
                forced = any(t == '-f' or t.startswith('--force') or t.startswith('+') for t in arguments)
                protected = any(t.lstrip('+').split(':')[-1].removeprefix('refs/heads/') in
                                ('main', 'master', 'prod', 'production') for t in arguments)
                # A force push without an explicit ref may use configured protected defaults.
                explicit_ref = any(t in ('main', 'master', 'prod', 'production') or ':' in t for t in arguments)
                if forced and (protected or not explicit_ref):
                    return deny('force push may replace a protected branch.')
        if re.search(r'(?i)(?:remove-item|\brd\b|\brmdir\b).*?(?:[a-z]:\\(?:\s|$)|\$env:userprofile|\$home)', flat):
            return deny('Windows root or home removal detected.')
        return 0
    except (ValueError, TypeError, KeyError):
        return deny('shell check received an invalid event.')


if __name__ == '__main__':
    sys.exit(main())
