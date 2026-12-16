"""icij searches the Offshore Leaks Database by name and reports only what an answer carries."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_command_input_handling import _Isolated  # noqa: E402

# Shape as the live API returned it on 2026-12-12 (HTTP 201).
FOUND = {"result": [
    {"id": "11011863", "name": "MOSSACK FONSECA & CO.",
     "description": "Intermediary node extracted from the Panama Papers data.",
     "match": False, "score": 83.33333333333334,
     "types": [{"id": "https://offshoreleaks.icij.org/schema/oldb/intermediary", "name": "Intermediary"}]},
    {"id": "10022201", "name": "MOSSACK FONSECA LIMITED",
     "description": "Entity node extracted from the Panama Papers data.",
     "match": False, "score": 65.21739130434783,
     "types": [{"id": "https://offshoreleaks.icij.org/schema/oldb/entity", "name": "Entity"}]},
]}
NOT_FOUND = {"result": []}
URL = 'https://offshoreleaks.icij.org/api/v1/reconcile'


def _run(params, payload, status=201):
    with _Isolated('icij') as module:
        module.wire.payload, module.wire.status = payload, status
        text, urls = module.run(*params)
        return text, urls, list(module.wire.calls)


class IcijTests(unittest.TestCase):
    def test_a_name_is_sent_whole_in_the_body_and_never_in_the_url(self):
        text, urls, calls = _run(['Mossack', 'Fonseca'], FOUND)
        self.assertEqual(urls, [URL])
        self.assertIn("'query': 'Mossack Fonseca'", calls[0]['carried'])
        self.assertIn("'limit': 10", calls[0]['carried'])

    def test_a_match_is_shown_with_type_source_score_and_link(self):
        text, _, _ = _run(['Mossack', 'Fonseca'], FOUND)
        self.assertTrue(text.startswith('**ICIJ Offshore Leaks**\n\nSearch for `Mossack Fonseca`:'))
        self.assertIn('| `MOSSACK FONSECA & CO.` | `Intermediary` | '
                      '`Intermediary node extracted from the Panama Papers data.` | `83` | '
                      '[11011863](https://offshoreleaks.icij.org/nodes/11011863) |', text)
        self.assertIn('| `MOSSACK FONSECA LIMITED` | `Entity` |', text)
        self.assertIn('not evidence of wrongdoing', text)

    def test_no_match_is_said_only_for_an_empty_result_list(self):
        self.assertIn('No match', _run(['nobody'], NOT_FOUND)[0])
        for payload in ({}, {'code': 500, 'message': 'Server Error'}, {'result': None}, []):
            with self.subTest(payload=payload):
                text = _run(['nobody'], payload)[0]
                self.assertIn('Failed ICIJ Offshore Leaks lookup', text)
                self.assertNotIn('No match', text)

    def test_a_match_without_a_name_is_left_out(self):
        nameless = [dict(FOUND['result'][0], name=value) for value in (None, '')] + ['x', 3]
        text = _run(['Mossack'], {'result': nameless + [FOUND['result'][1]]})[0]
        rows = [line for line in text.split('\n') if line.startswith('| ') and not line.startswith(('| Name', '| :-'))]
        self.assertEqual(len(rows), 1, rows)
        self.assertTrue(rows[0].startswith('| `MOSSACK FONSECA LIMITED` |'), rows[0])
        self.assertIn('No match', _run(['Mossack'], {'result': nameless})[0])

    def test_the_name_searched_for_cannot_leave_its_code_span(self):
        for payload in (FOUND, NOT_FOUND):
            with self.subTest(found=bool(payload['result'])):
                self.assertIn('`ab @all`', _run(['a`b', '@all'], payload)[0])

    def test_an_error_status_is_a_failed_lookup_even_with_a_result_list(self):
        self.assertIn('Failed ICIJ Offshore Leaks lookup', _run(['nobody'], NOT_FOUND, status=500)[0])
        self.assertIn('limit reached', _run(['nobody'], NOT_FOUND, status=429)[0])

    def test_no_name_or_a_very_long_one_sends_nothing(self):
        for params in ([], ['   '], ['x' * 201]):
            with self.subTest(params=params):
                text, urls, _ = _run(params, FOUND)
                self.assertEqual(urls, [])
                self.assertTrue(text.strip())

    def test_a_node_id_that_is_not_a_number_gets_no_link(self):
        payload = {"result": [dict(FOUND["result"][0], id='1/../../x?y=[a](https://evil.example)')]}
        text, _, _ = _run(['Mossack'], payload)
        self.assertIn('`MOSSACK FONSECA & CO.`', text)
        self.assertNotIn('evil.example', text)
        self.assertNotIn('/nodes/', text)

    def test_a_node_id_with_a_trailing_line_break_gets_no_link(self):
        for node in ('11011863\n', '11011863\r\n', '\u0661\u0662\u0663'):
            with self.subTest(node=node):
                payload = {"result": [dict(FOUND["result"][0], id=node)]}
                text, _, _ = _run(['Mossack'], payload)
                self.assertIn('`MOSSACK FONSECA & CO.`', text)
                self.assertNotIn('/nodes/', text)
                rows = [line for line in text.split('\n') if line.startswith('| `MOSSACK')]
                self.assertEqual(len(rows), 1)
                self.assertTrue(rows[0].endswith(' | `-` |'), rows[0])

    def test_redirects_are_not_followed(self):
        source = (Path(__file__).resolve().parent.parent / 'commands' / 'icij' / 'command.py').read_text()
        self.assertIn('allow_redirects=False', source)


if __name__ == '__main__':
    unittest.main()
