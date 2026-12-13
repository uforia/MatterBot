"""yaraify reads a `lookup_hash` answer as one object: the file, and its scans."""

import copy
import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

# The live API's answer for the EICAR test file, without a key, on 2026-12-13.
RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'yaraify.json').read_text())
SHA256 = RECORDED['query']


def _text(payload, status=200):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.yaraify.command')
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@yaraify', 'soc', 'alice', [SHA256], [], None)
        return result['messages'][0]['text']


class AnswerTests(unittest.TestCase):
    def test_the_recorded_answer_shows_the_file_and_what_matched(self):
        text = _text(RECORDED['answer'])
        self.assertIn(f'**Yaraify results for `{SHA256}` (sha256):**', text)
        for row in (f'| **SHA256** | `{SHA256}` |', '| **File type** | `text/plain` |', '| **Size** | `68` |',
                    '| **Sightings** | `283` |', '| **Scans** | `10` |'):
            self.assertIn(row, text)
        self.assertIn('| **File names** | `eicar.com`, `sample.bin`, `eicar.com.txt`, `eicar-teszt.txt` |', text)
        self.assertIn('`Eicar-Signature`', text)

    def test_a_rule_that_matched_in_several_scans_is_listed_once(self):
        text = _text(RECORDED['answer'])
        # Four scans matched the same four rules.
        self.assertIn('**Matched YARA rules (4):**', text)
        self.assertEqual(text.count('- `SUSP_Just_EICAR`'), 1)

    def test_rules_of_unpacked_files_count_too(self):
        answer = copy.deepcopy(RECORDED['answer'])
        answer['data']['tasks'][0]['unpack_results'] = [{'rule_name': 'Unpacked_Rule'}, 'not a match']
        text = _text(answer)
        self.assertIn('**Matched YARA rules (5):**', text)
        self.assertIn('- `Unpacked_Rule`', text)

    def test_a_file_no_rule_matched(self):
        answer = copy.deepcopy(RECORDED['answer'])
        for task in answer['data']['tasks']:
            task['static_results'] = []
        self.assertIn('No YARA rule matched in any scan.', _text(answer))

    def test_more_rules_than_the_limit(self):
        answer = copy.deepcopy(RECORDED['answer'])
        answer['data']['tasks'][0]['static_results'] = [{'rule_name': f'rule_{n}'} for n in range(30)]
        text = _text(answer)
        self.assertIn('- `rule_19`', text)
        self.assertNotIn('- `rule_20`', text)
        self.assertIn('more rule(s)', text)

    def test_an_unknown_hash_and_an_answer_with_nothing_in_it(self):
        self.assertEqual(_text({'query_status': 'no_results'}), f'Yaraify has no record for `{SHA256}` (sha256).')
        for data in (None, {}, [], 'text', {'metadata': 'x', 'tasks': 'y'}):
            with self.subTest(data=data):
                self.assertEqual(_text({'query_status': 'ok', 'data': data}),
                                 f'Yaraify returned status=ok but no samples for `{SHA256}`.')


if __name__ == '__main__':
    unittest.main()
