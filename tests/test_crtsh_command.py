"""crt.sh entries are not uniform; a missing field must not lose the whole lookup."""

import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))


class FakeResponse(object):
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


def _run(payload):
    """Run the module's process() with crt.sh answering `payload`."""
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')
    fake.get = lambda url, headers=None, timeout=None: FakeResponse(payload)
    sys.modules['requests'] = fake
    sys.modules.pop('commands.crtsh.command', None)
    try:
        command = importlib.import_module('commands.crtsh.command')
        return command.process('@crtsh', 'soc', 'alice', ['example.com'], [], None)
    finally:
        sys.modules.pop('commands.crtsh.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


FULL = {'issuer_name': 'CA One', 'common_name': 'a.example.com',
        'entry_timestamp': '2026-01-02T00:00:00', 'not_before': '2026-01-01', 'not_after': '2026-04-01'}
NO_TIMESTAMP = {'issuer_name': 'CA Two', 'common_name': 'b.example.com',
                'not_before': '2025-01-01', 'not_after': '2025-04-01'}
NULL_TIMESTAMP = dict(NO_TIMESTAMP, common_name='c.example.com', entry_timestamp=None)


class CrtshEntryShapeTests(unittest.TestCase):
    def test_an_entry_without_a_timestamp_does_not_lose_the_lookup(self):
        text = _run([NO_TIMESTAMP, FULL, NULL_TIMESTAMP])['messages'][0]['text']
        self.assertNotIn('An error occurred', text)
        for name in ('a.example.com', 'b.example.com', 'c.example.com'):
            self.assertIn(name, text)
        self.assertLess(text.index('a.example.com'), text.index('b.example.com'))
        self.assertIn('`N/A`', text)

    def test_only_entries_without_a_timestamp(self):
        text = _run([NO_TIMESTAMP])['messages'][0]['text']
        self.assertIn('b.example.com', text)

    def test_a_non_object_entry_is_skipped(self):
        text = _run(['unexpected', FULL])['messages'][0]['text']
        self.assertIn('a.example.com', text)

    def test_a_non_list_answer_is_no_result_rather_than_a_crash(self):
        self.assertEqual(_run({'error': 'rate limited'}), {'messages': []})

    def test_an_empty_answer_is_no_result(self):
        self.assertEqual(_run([]), {'messages': []})


if __name__ == '__main__':
    unittest.main()
