"""dnstwist keeps the library's results, DNS answers included, inside its code block (#430).

The `dnstwist` package is not run: a stand-in returns the results.
"""

import importlib
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


def _run(domain, results):
    """process() with dnstwist returning `results`. Returns its text."""
    library = types.ModuleType('dnstwist')
    library.run = lambda **kwargs: results
    with harness._isolated(REPO_ROOT), mock.patch.dict(sys.modules, {'dnstwist': library}):
        command = importlib.import_module('commands.dnstwist.command')
        result = command.process('@dnstwist', 'soc', 'alice', [domain], [], None)
        return '\n'.join(message.get('text', '') for message in result['messages'])


class ResultTests(unittest.TestCase):
    def test_a_line_of_backticks_does_not_close_the_code_block(self):
        text = _run('example.com', [
            {'fuzzer': 'addition', 'domain': '```'},
            {'fuzzer': 'addition', 'domain': '@all', 'dns_ns': ['[p](https://evil.example/p)']},
        ])
        self.assertEqual(harness._escapes(text)[0], [])
        self.assertEqual([line for line in text.split('\n') if line.strip() == '```'], ['```', '```'])

    def test_ordinary_results_read_as_before(self):
        text = _run('example.com', [{'fuzzer': 'addition', 'domain': 'examplea.com', 'dns_a': ['192.0.2.1']}])
        self.assertIn('## addition (1)\n  examplea.com  [A=192.0.2.1]', text)


if __name__ == '__main__':
    unittest.main()
