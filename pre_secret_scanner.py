"""PreToolUse hook. Deny matched secrets without echoing the payload."""
import sys
from guard_common import PATTERN, deny, event, normalized, text


def main():
    try:
        data = event()
        tool = data.get('tool_name', '')
        if tool not in ('Write', 'Edit', 'MultiEdit'):
            return 0
        payload = data.get('tool_input', {})
        if not isinstance(payload, dict):
            raise ValueError('Invalid tool input')
        if tool == 'MultiEdit':
            edits = payload.get('edits', [])
            if not isinstance(edits, list) or any(not isinstance(item, dict) for item in edits):
                raise ValueError('Invalid edits')
            parts = [text(item.get('new_string', '')) for item in edits]
        else:
            parts = [text(payload.get('content' if tool == 'Write' else 'new_string', ''))]
        if any(PATTERN.search(normalized(part)) for part in parts):
            return deny('credential pattern detected. Use an environment variable reference.')
        return 0
    except (ValueError, TypeError, KeyError):
        return deny('secret check received an invalid event.')


if __name__ == '__main__':
    sys.exit(main())
