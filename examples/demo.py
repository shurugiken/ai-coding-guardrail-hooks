"""Send an invented write event through the real hook process."""
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
event = {'tool_name': 'Write', 'tool_input': {'file_path': 'sample.py', 'content': 'ghp_' + 'A' * 36}}
result = subprocess.run([sys.executable, '-B', str(root / 'pre_secret_scanner.py')],
                        input=json.dumps(event), capture_output=True, text=True)
assert result.returncode == 2
print(result.stderr, end='')
print('Exit code:', result.returncode)
