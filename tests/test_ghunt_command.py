"""ghunt keeps the address it was asked about and the tool's error line inside their code spans (#430).

The `ghunt` tool is not run: `shutil.which` and `subprocess.run` are stood in for.
"""

import importlib
import subprocess
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


def _run(email, stdout='', stderr=''):
    """process() with the tool answering `stdout` and `stderr` and writing no JSON. Returns its text."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.ghunt.command')
        command.shutil = types.SimpleNamespace(which=lambda name: '/nonexistent/ghunt')
        command.subprocess = types.SimpleNamespace(
            run=lambda *args, **kwargs: types.SimpleNamespace(stdout=stdout, stderr=stderr, returncode=1),
            TimeoutExpired=subprocess.TimeoutExpired)
        result = command.process('@ghunt', 'soc', 'alice', [email], [], None)
        return '\n'.join(message.get('text', '') for message in result['messages'])


class EchoTests(unittest.TestCase):
    def test_the_tools_error_line_stays_in_its_code_span(self):
        text = _run('user@example.com', stderr='x`@all[p](https://evil.example/p)y\nsecond line')
        self.assertEqual(text, 'Ghunt returned no parseable result for `user@example.com`. '
                               'ghunt stderr: `x@all[p](https://evil.example/p)y`')
        self.assertEqual(harness._escapes(text)[0], [])

    def test_a_backtick_in_the_address_does_not_end_its_code_span(self):
        # The address check lets a backtick into the part before the @.
        text = _run('x`_y_`z@example.com', stderr='no profile')
        self.assertTrue(text.startswith('Ghunt returned no parseable result for `x_y_z@example.com`.'), text)


if __name__ == '__main__':
    unittest.main()
