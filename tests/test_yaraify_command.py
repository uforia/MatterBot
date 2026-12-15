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
from matterbot_structured import to_legacy  # noqa: E402

# The live API's answer for the EICAR test file, without a key, on 2026-12-13.
RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'yaraify.json').read_text())
SHA256 = RECORDED['query']


def _message(payload, status=200):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.yaraify.command')
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@yaraify', 'soc', 'alice', [SHA256], [], None)
        return to_legacy(result)['messages'][0]


def _text(payload, status=200):
    return _message(payload, status)['text']


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **') or line.startswith('| ***')]


class AnswerTests(unittest.TestCase):
    def test_the_recorded_answer_shows_the_file_and_what_matched(self):
        text = _text(RECORDED['answer'])
        self.assertTrue(text.startswith(f'**Yaraify**\n\nResults for `{SHA256}` (sha256):'))
        rows = _rows(text)
        self.assertEqual(rows[:12], [
            '| ***File*** |  |',
            f'| **SHA256** | `{SHA256}` |',
            '| **File type** | `text/plain` |',
            '| **Size** | `68` |',
            '| **File names** | `eicar.com, sample.bin, eicar.com.txt, eicar-teszt.txt` |',
            '| ***Seen*** |  |',
            '| **First seen** | `2022-06-29 20:19:34 UTC` |',
            '| **Last seen** | `2026-12-01 08:55:05 UTC` |',
            '| **Sightings** | `283` |',
            '| **Scans** | `10` |',
            '| ***Detection*** |  |',
            rows[11],
        ])
        self.assertTrue(rows[11].startswith('| **ClamAV** | `{HEX}test.test.eicar.1040.UNOFFICIAL, '))
        self.assertIn('Eicar-Signature', rows[11])
        self.assertEqual(len(rows), 12)

    def test_a_rule_that_matched_in_several_scans_is_listed_once(self):
        text = _text(RECORDED['answer'])
        # Four scans matched the same four rules.
        self.assertIn('#### Matched YARA rules (4)\n\n| Rule |\n| :- |\n| `malw_eicar` |', text)
        self.assertEqual(text.count('| `SUSP_Just_EICAR` |'), 1)

    def test_the_card_has_the_file_and_one_line_per_rule(self):
        card = _message(RECORDED['answer'])['card']
        self.assertEqual(card['text'], f'**Yaraify**\n\nResults for `{SHA256}` (sha256):')
        file, rules = card['attachments']
        self.assertEqual([field['title'] for field in file['fields'] if not field['value']], ['File', 'Seen', 'Detection'])
        self.assertEqual(rules['title'], 'Matched YARA rules (4)')
        self.assertEqual(rules['text'].split('\n'), [
            '- **Rule**: `malw_eicar`', '- **Rule**: `Multi_EICAR_ac8f42d6`',
            '- **Rule**: `SUSP_Just_EICAR`', '- **Rule**: `SUSP_Just_EICAR_RID2C24`'])

    def test_rules_of_unpacked_files_count_too(self):
        answer = copy.deepcopy(RECORDED['answer'])
        answer['data']['tasks'][0]['unpack_results'] = [{'rule_name': 'Unpacked_Rule'}, 'not a match']
        text = _text(answer)
        self.assertIn('#### Matched YARA rules (5)', text)
        self.assertIn('| `Unpacked_Rule` |', text)

    def test_a_file_no_rule_matched(self):
        answer = copy.deepcopy(RECORDED['answer'])
        for task in answer['data']['tasks']:
            task['static_results'] = []
        text = _text(answer)
        self.assertTrue(text.endswith('\n\nNo YARA rule matched in any scan.'))
        self.assertNotIn('Matched YARA rules', text)

    def test_more_rules_than_the_limit(self):
        answer = copy.deepcopy(RECORDED['answer'])
        answer['data']['tasks'][0]['static_results'] = [{'rule_name': f'rule_{n}'} for n in range(30)]
        text = _text(answer)
        self.assertIn('#### Matched YARA rules (34)', text)
        self.assertIn('| `rule_19` |', text)
        self.assertNotIn('| `rule_20` |', text)
        self.assertTrue(text.endswith('_… 14 more rule(s); see yaraify.abuse.ch for the full set._'))

    def test_more_file_names_than_shown(self):
        answer = copy.deepcopy(RECORDED['answer'])
        for number, task in enumerate(answer['data']['tasks']):
            task['file_name'] = f'name_{number}.bin'
        self.assertIn('| **File names** | `name_0.bin, name_1.bin, name_2.bin, name_3.bin, name_4.bin and 5 more` |',
                      _rows(_text(answer)))

    def test_api_text_stays_in_its_code_span(self):
        answer = copy.deepcopy(RECORDED['answer'])
        answer['data']['tasks'][0]['static_results'] = [{'rule_name': 'x` @all | [y](https://evil.example)\nz'}]
        answer['data']['tasks'][0]['file_name'] = 'a`@here|b'
        text = _text(answer)
        self.assertIn('| `x @all ¦ [y](https://evil.example) z` |', text)
        self.assertIn('`a@here¦b, ', text)

    def test_an_unknown_hash_and_an_answer_with_nothing_in_it(self):
        self.assertEqual(_text({'query_status': 'no_results'}), f'Yaraify has no record for `{SHA256}` (sha256).')
        for data in (None, {}, [], 'text', {'metadata': 'x', 'tasks': 'y'}):
            with self.subTest(data=data):
                self.assertEqual(_text({'query_status': 'ok', 'data': data}),
                                 f'Yaraify returned status=ok but no samples for `{SHA256}`.')


if __name__ == '__main__':
    unittest.main()
