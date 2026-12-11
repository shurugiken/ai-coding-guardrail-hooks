# AI coding guardrail hooks

Three Claude Code hooks check proposed file content and shell commands before tools run, and warn when a memory index reaches a configured size. Blocking messages name the problem without echoing the submitted content.

These checks make common mistakes visible at the point of action. They are small local safeguards that can be read and tested without a network service.

## Quick start

Requires Python 3.11 or later, with no runtime packages.

```sh
python examples/demo.py
python -m unittest discover -s tests -v
```

Copy the four Python files to a stable directory. Merge [settings.example.json](settings.example.json) into your Claude Code hook settings, replacing every absolute placeholder path. Quote paths containing spaces and use the correct Python executable for your system. Keep `guard_common.py` beside both blocking hooks. Configure the actual memory index path and your own cap; the supplied sizes are examples, not a claim about a harness limit.

The configuration follows the [Claude Code hooks reference](https://code.claude.com/docs/en/hooks). PreToolUse exit code 2 blocks the tool call. SessionStart can return JSON with additional context. The hooks only receive the events selected by your matcher settings.

## Example output

Captured from `python examples/demo.py`; see [examples/output.txt](examples/output.txt).

```text
Blocked: credential pattern detected. Use an environment variable reference.
Exit code: 2
```

## How it works

`pre_secret_scanner.py` checks Write content, Edit replacement text and each MultiEdit replacement. It normalizes several common escape forms and looks for narrow credential formats. There is no secret-file exception. Matching content is blocked with exit code 2. It reads no destination file, so a credential assembled across separate edits can be missed.

`pre_bash_firewall.py` checks text for root or home removal, disk overwrites, a common fork bomb and force pushes that might replace a protected branch. It never executes the command. Messages omit the submitted command because it may contain sensitive values.

`memory_doctor.py` checks file size without reading the memory contents. At the warning threshold it emits SessionStart JSON; below it the hook is quiet. Missing files are ignored. It never trims the index.

## Limits

Shell syntax is too broad for this small rule set to be a security boundary. Indirection, encoded commands and other interpreters can bypass it, while quoted examples may be blocked. The secret detector only checks supplied replacement text and a few known formats. Unrecognized credentials and split writes need separate review. Invalid events for a blocking hook fail closed. A user who controls the hook settings can disable these checks. Windows and Ubuntu CI run the Python tests; no live Claude session was modified for this project.
