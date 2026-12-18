"""holehe keeps the tool's output inside its code block, and the address inside its code span (#430).

The `holehe` tool is not run: `shutil.which` and `subprocess.run` are stood in for.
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


def _run(email, stdout):
    """process() with the tool printing `stdout`. Returns its text."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.holehe.command')
        command.shutil = types.SimpleNamespace(which=lambda name: '/nonexistent/holehe')
        command.subprocess = types.SimpleNamespace(
            run=lambda *args, **kwargs: types.SimpleNamespace(stdout=stdout, stderr='', returncode=0),
            TimeoutExpired=subprocess.TimeoutExpired)
        result = command.process('@holehe', 'soc', 'alice', [email], [], None)
        return '\n'.join(message.get('text', '') for message in result['messages'])


class OutputTests(unittest.TestCase):
    def test_a_line_of_backticks_does_not_close_the_code_block(self):
        text = _run('user@example.com', '[+] ```\n[+] @all\n[+] [p](https://evil.example/p)\n')
        self.assertEqual(harness._escapes(text)[0], [])
        self.assertEqual([line for line in text.split('\n') if line.strip() == '```'], ['```', '```'])

    def test_a_backtick_in_the_address_does_not_end_its_code_span(self):
        # The address check lets a backtick into the part before the @.
        text = _run('x`_y_`z@example.com', '[+] example.com\n')
        self.assertTrue(text.startswith('**Holehe results for `x_y_z@example.com`:**'), text)

    def test_ordinary_output_reads_as_before(self):
        text = _run('user@example.com', '[+] example.com\n[+] example.org\n')
        self.assertIn('  example.com\n  example.org', text)


if __name__ == '__main__':
    unittest.main()
