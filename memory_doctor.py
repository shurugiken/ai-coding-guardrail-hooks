"""SessionStart hook. Report size only; do not change or echo memory text."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--memory', default='MEMORY.md')
    parser.add_argument('--cap', type=int, default=24000)
    parser.add_argument('--warn-at', type=int, default=22000)
    args = parser.parse_args()
    if args.cap <= 0 or not 0 < args.warn_at <= args.cap:
        parser.error('Thresholds must be positive and warn-at must not exceed cap')
    try:
        size = Path(args.memory).stat().st_size
    except OSError:
        return 0
    if size >= args.warn_at:
        context = ('Memory index is %d bytes; configured cap is %d bytes. '
                   'Move detail to separate notes before the index grows further.') % (size, args.cap)
        print(json.dumps({'hookSpecificOutput': {'hookEventName': 'SessionStart', 'additionalContext': context}}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
