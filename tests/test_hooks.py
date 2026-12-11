import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class HookTests(unittest.TestCase):
    def hook(self, name, event, *args):
        return subprocess.run([sys.executable, '-B', str(ROOT / name), *args],
                              input=json.dumps(event), capture_output=True, text=True, encoding='utf-8',
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONIOENCODING='utf-8'))

    def test_secret_blocked_without_disclosing_any_input(self):
        secret = 'ghp_' + 'A' * 36
        escaped = ''.join('\\u%04x' % ord(c) for c in secret)
        encoded = ''.join('%%%02X' % ord(c) for c in secret)
        for value in (secret, escaped, escaped.replace('\\', '\\\\'), encoded):
            for tool, payload in [('Write', {'content': value}), ('Edit', {'new_string': value}),
                                  ('MultiEdit', {'edits': [{'new_string': value}]})]:
                with self.subTest(tool=tool, encoding=value[:5]):
                    event = {'tool_name': tool, 'tool_input': dict(payload, file_path=value)}
                    result = self.hook('pre_secret_scanner.py', event)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn('Blocked', result.stderr)
                    self.assertNotIn(value, result.stdout + result.stderr)
                    self.assertNotIn(secret, result.stdout + result.stderr)

    def test_allowed_content_and_unknown_tool(self):
        for text in ('', 'café " \\ ' * 10000, 'use an environment variable'):
            result = self.hook('pre_secret_scanner.py', {'tool_name': 'Write', 'tool_input': {'content': text}})
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.hook('pre_secret_scanner.py', {'tool_name': 'Read'}).returncode, 0)

    def test_secret_files_have_no_bypass(self):
        result = self.hook('pre_secret_scanner.py', {'tool_name': 'Write', 'tool_input': {
            'file_path': '.env', 'content': 'ghp_' + 'B' * 36}})
        self.assertEqual(result.returncode, 2)

    def test_invalid_events_fail_closed(self):
        for event in ([], {'tool_name': 'Write', 'tool_input': []},
                      {'tool_name': 'Write', 'tool_input': {'content': 3}}):
            self.assertEqual(self.hook('pre_secret_scanner.py', event).returncode, 2)

    def test_catastrophic_commands_blocked(self):
        commands = ['rm -rf /', 'rm -r -f -- "$HOME"', 'sudo rm -rf ~/*',
                    'rm --recursive --force /', 'rm -rf /; echo done',
                    ':(){ :|:& };:', 'mkfs.ext4 /dev/example',
                    'dd if=sample of=/dev/example',
                    'git push --force origin main', 'git push origin HEAD:main -f',
                    'git push -f origin HEAD:refs/heads/main', 'git push origin +HEAD:main',
                    'git push origin main --force-with-lease',
                    'Remove-Item -LiteralPath C:\\ -Recurse -Force', 'cmd /c rd /s /q C:\\']
        for command in commands:
            with self.subTest(command=command):
                result = self.hook('pre_bash_firewall.py', {'tool_input': {'command': command}})
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn(command, result.stderr)

    def test_safe_shell_commands_allowed(self):
        for command in ('git status', 'git push origin feature', 'rm ./scratch.txt', 'echo café'):
            self.assertEqual(self.hook('pre_bash_firewall.py', {'tool_input': {'command': command}}).returncode, 0)

    def test_memory_warning_is_read_only_and_does_not_echo_contents(self):
        with tempfile.TemporaryDirectory(dir=ROOT / 'tests') as folder:
            path = Path(folder) / 'MEMORY.md'
            for size, warning in ((1, False), (90, True), (101, True)):
                path.write_bytes(b'X' * size)
                before = (path.stat().st_size, path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
                result = self.hook('memory_doctor.py', {}, '--memory', str(path), '--cap', '100', '--warn-at', '90')
                self.assertEqual(result.returncode, 0, result.stderr)
                if warning:
                    data = json.loads(result.stdout)
                    self.assertIn(str(size), data['hookSpecificOutput']['additionalContext'])
                    self.assertNotIn('X' * size, result.stdout)
                else:
                    self.assertEqual(result.stdout, '')
                self.assertEqual(before, (path.stat().st_size, path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest()))

    def test_memory_missing_and_invalid_thresholds(self):
        self.assertEqual(self.hook('memory_doctor.py', {}, '--memory', 'absent-memory.md').returncode, 0)
        self.assertNotEqual(self.hook('memory_doctor.py', {}, '--cap', '0').returncode, 0)


if __name__ == '__main__':
    unittest.main()
