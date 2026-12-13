"""unprotectit answers with its own message when its cache cannot be built."""

import importlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

FAILED = 'Building the Unprotect.it cache failed; see the bot log for details.'
CACHE = {'techniques': {'1': {'id': 1, 'key': 'peb-flag', 'unprotect_id': 'U0101', 'name': 'PEB flag',
                              'description': 'Reads the BeingDebugged flag.', 'tags': 'antidebug'}}}


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='upi-'))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def _run(self, params, status=200, payload=None, cache=None):
        path = self.dir / 'unprotectit.json'
        if cache is not None:
            path.write_text(json.dumps(cache))
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.unprotectit.command')
            command.settings.CACHE = str(path)
            wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
            result = command.process('@upi', 'soc', 'alice', list(params), [], None)
            return [message['text'] for message in result['messages']], list(wire.calls)

    def test_an_api_that_is_gone_gets_the_modules_own_message(self):
        # What https://unprotect.it/api answers now: 404, with a page that is not JSON.
        texts, calls = self._run(['peb'], status=404, payload=ValueError('Expecting value'))
        self.assertEqual(texts, [FAILED])
        self.assertEqual(len(calls), 1)

    def test_an_api_that_lists_nothing(self):
        self.assertEqual(self._run(['peb'], payload={})[0], [FAILED])

    def test_a_cache_from_before_keeps_answering(self):
        texts, calls = self._run(['peb'], status=404, cache=CACHE)
        self.assertEqual(calls, [])
        self.assertIn('[U0101](https://unprotect.it/technique/peb-flag)', texts[0])

    def test_a_failed_rebuild_keeps_the_old_cache_and_says_so(self):
        texts, _ = self._run(['rebuildcache'], status=404, cache=CACHE)
        self.assertEqual(texts, [FAILED])
        self.assertEqual(json.loads((self.dir / 'unprotectit.json').read_text()), CACHE)


if __name__ == '__main__':
    unittest.main()
