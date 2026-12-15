"""grayhat's table shows every bucket once.

The module needs pandas, which is not installed where the tests run. A stand-in
with the three calls the module makes (DataFrame, sort_values, to_csv) lets it
be imported; the CSV it writes here is not what pandas would write.
"""

import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


class _Frame:
    def __init__(self, rows):
        self.rows = list(rows)

    def sort_values(self, by):
        return _Frame(sorted(self.rows, key=lambda row: str(row.get(by))))

    def to_csv(self, output, index=False):
        output.write('\n'.join(','.join(str(v) for v in row.values()) for row in self.rows))


def _files(count, path='a/test.txt'):
    return {'files': [{'id': n, 'bucket': f'bucket-{n}.example', 'fullPath': path, 'type': 'aws', 'size': n,
                       'lastModified': 1700000000 + n} for n in range(count)]}


def _run(answer):
    had = sys.modules.get('pandas')
    sys.modules['pandas'] = types.SimpleNamespace(DataFrame=_Frame)
    try:
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.grayhat.command')
            harness._set_keys(command.settings)
            wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, answer, None
            result = command.process('@grayhat', 'soc', 'alice', ['test'], [], None)
            return result['messages']
    finally:
        if had is None:
            del sys.modules['pandas']
        else:
            sys.modules['pandas'] = had


class TableTests(unittest.TestCase):
    def test_a_short_list_is_shown_once(self):
        messages = _run(_files(3))
        text = messages[0]['text']
        self.assertIn('**Showing 3 bucket(s).**', text)
        rows = [line for line in text.splitlines() if line.startswith('| `bucket-')]
        self.assertEqual(len(rows), 3)
        self.assertEqual(len(set(rows)), 3)
        self.assertNotIn('more bucket(s)', text)
        self.assertEqual(len(messages[1]['uploads']), 1)

    def test_a_long_list_stops_at_the_limit_and_says_what_is_left(self):
        text = _run(_files(200, path='x' * 150))[0]['text']
        rows = [line for line in text.splitlines() if line.startswith('| `bucket-')]
        self.assertEqual(len(set(rows)), len(rows))
        self.assertLess(len(rows), 200)
        self.assertLess(len(text), 10100)
        self.assertIn('*%d more bucket(s) are in the csv.*' % (200 - len(rows),), text)

    def test_a_file_name_cannot_break_the_table(self):
        text = _run(_files(1, path='a|b\nc'))[0]['text']
        row = next(line for line in text.splitlines() if line.startswith('| `bucket-'))
        self.assertEqual(row.count('|'), 6)


if __name__ == '__main__':
    unittest.main()
