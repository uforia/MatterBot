"""watch keeps a duration it cannot read inside the code span it echoes it in (#430)."""

import importlib
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

HOSTILE = 'x`@all[p](https://evil.example/p)y'


def _run(params):
    """process() with the watch list in a temporary folder. Returns (its text, whether the list was written)."""
    conn = types.SimpleNamespace(users=types.SimpleNamespace(get_user_by_username=lambda name: {'id': 'u' * 26}))
    with tempfile.TemporaryDirectory() as folder, harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.watch.command')
        command._store._STATE_FILE = Path(folder) / 'watchlist.json'
        result = command.process('@watch', 'soc', 'alice', list(params), [], conn)
        written = command._store._STATE_FILE.exists()
        return '\n'.join(message.get('text', '') for message in result['messages']), written


class DurationTests(unittest.TestCase):
    def test_a_duration_it_cannot_read_stays_in_its_code_span(self):
        for params in (['add', 'abc', HOSTILE], ['abc', HOSTILE]):
            with self.subTest(params=params):
                text, written = _run(params)
                self.assertIn('`x@all[p](https://evil.example/p)y` is not a duration.', text)
                self.assertEqual(harness._escapes(text)[0], [])
                self.assertFalse(written)

    def test_an_ordinary_word_reads_as_before(self):
        text, _ = _run(['add', 'abc', '7x'])
        self.assertIn('`7x` is not a duration.', text)


if __name__ == '__main__':
    unittest.main()
