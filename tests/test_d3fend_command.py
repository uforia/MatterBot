"""d3fend shows the D3FEND countermeasures to an ATT&CK technique as a card, by tactic."""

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

# D3FEND's answer for T1055.012 on 2026-12-16, trimmed to the values the module reads.
RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'd3fend.json').read_text())['answer']
ONTOLOGY = 'http://d3fend.mitre.org/ontologies/d3fend.owl#'


def _row(ident, label, term, tactic, rel=None, artifact=None):
    row = {'def_tech_id': {'value': ident}, 'def_tech_label': {'value': label}, 'def_tech': {'value': term},
           'def_tactic_label': {'value': tactic}}
    if artifact:
        row.update({'def_artifact_rel_label': {'value': rel}, 'def_artifact_label': {'value': artifact}})
    return row


def _answer(rows, name='Process Hollowing'):
    return {'off_to_def': {'results': {'bindings': rows}}, 'description': {'@graph': [{'rdfs:label': name}]}}


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return copy.deepcopy(self._payload)


def _run(params, payload=RECORDED, status=200, settings=None):
    """process() with D3FEND answering `payload`: (the result, its text, the requests made as (url, headers))."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.d3fend.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url, headers=None, **kwargs):
            asked.append((url, dict(headers or {})))
            if payload == 'refused':
                raise command.requests.RequestException('refused')
            return _Answer(status, payload)

        command.requests.get = get
        result = command.process('@d3fend', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _table(text):
    return [line for line in text.split('\n') if line.startswith('| [') or line.startswith('| `')]


class AnswerTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        result, text, asked = _run(['t1055.012'])
        self.assertEqual([url for url, _ in asked], ['https://d3fend.mitre.org/api/offensive-technique/attack/T1055.012.json'])
        self.assertEqual(asked[0][1]['Accept'], 'application/json')
        self.assertTrue(text.startswith('**MITRE D3FEND**\n\nD3FEND for ATT&CK technique `T1055.012`:'))
        for row in ('| **Technique** | [T1055.012](https://attack.mitre.org/techniques/T1055/012/) |',
                    '| **Name** | `Process Hollowing` |',
                    '| **Countermeasures** | `4` |',
                    '| **D3FEND** | [T1055.012 on D3FEND](https://d3fend.mitre.org/offensive-technique/attack/T1055.012/) |'):
            self.assertIn(row, text)
        self.assertIn('#### Countermeasures, by tactic', text)
        # Harden comes before Detect, as in D3FEND's matrix; the two rows without a countermeasure are not shown.
        self.assertEqual(_table(text), [
            '| [D3-PSEP](https://d3fend.mitre.org/technique/d3f:ProcessSegmentExecutionPrevention/) '
            '| `Process Segment Execution Prevention` | `Harden` | `neutralizes Process Segment` |',
            '| [D3-SAOR](https://d3fend.mitre.org/technique/d3f:SegmentAddressOffsetRandomization/) '
            '| `Segment Address Offset Randomization` | `Harden` | `obfuscates Process Segment` |',
            '| [D3-MBT](https://d3fend.mitre.org/technique/d3f:MemoryBoundaryTracking/) '
            '| `Memory Boundary Tracking` | `Detect` | `analyzes Process Code Segment` |',
            '| [D3-PCSV](https://d3fend.mitre.org/technique/d3f:ProcessCodeSegmentVerification/) '
            '| `Process Code Segment Verification` | `Detect` | `verifies Process Code Segment` |'])
        self.assertNotIn('are shown', text)

    def test_a_countermeasure_with_several_artifacts_is_one_row(self):
        rows = [_row('D3-MBT', 'Memory Boundary Tracking', ONTOLOGY + 'MemoryBoundaryTracking', 'Detect', 'analyzes', 'Process Segment'),
                {},
                _row('D3-MBT', 'Memory Boundary Tracking', ONTOLOGY + 'MemoryBoundaryTracking', 'Detect', 'analyzes', 'Process Code Segment'),
                _row('D3-MBT', 'Memory Boundary Tracking', ONTOLOGY + 'MemoryBoundaryTracking', 'Detect')]
        _, text, _ = _run(['T1055.012'], _answer(rows))
        self.assertIn('| **Countermeasures** | `1` |', text)
        self.assertEqual([row.split(' | ')[-1] for row in _table(text)], ['`analyzes Process Code Segment, analyzes Process Segment` |'])

    def test_tactics_in_the_order_of_the_matrix_then_by_id(self):
        rows = [_row(ident, ident, ONTOLOGY + 'X', tactic) for ident, tactic in
                (('D3-RF', 'Restore'), ('D3-ZZ', 'Unheard'), ('D3-B', 'Detect'), ('D3-DI', 'Model'), ('D3-A', 'Detect'),
                 ('D3-FE', 'Harden'))]
        _, text, _ = _run(['T1055'], _answer(rows))
        self.assertEqual([row.split('[')[1].split(']')[0] for row in _table(text)], ['D3-DI', 'D3-FE', 'D3-A', 'D3-B', 'D3-RF', 'D3-ZZ'])

    def test_past_the_limit_a_note_says_how_many_there_are(self):
        _, text, _ = _run(['T1055.012'], settings={'MAX_COUNTERS': 2})
        self.assertEqual(len(_table(text)), 2)
        self.assertIn('| **Countermeasures** | `4` |', text)
        self.assertIn('_2 of 4 countermeasures are shown; D3FEND lists them all._', text)

    def test_a_link_only_for_an_id_and_a_name_of_the_ontology(self):
        rows = [_row('D3-A', 'Outside', 'https://example.org/onto#Thing', 'Detect'),
                _row('D3-B', 'Odd name', ONTOLOGY + 'Odd)Name', 'Detect'),
                _row('D3-x](https://example.org/)', 'Odd id', ONTOLOGY + 'Fine', 'Detect')]
        result, text, _ = _run(['T1055'], _answer(rows))
        ids = [record['fields'][0] for record in result['responses'][1]['records']]
        self.assertEqual(ids, [{'name': 'ID', 'value': 'D3-A'}, {'name': 'ID', 'value': 'D3-B'},
                               {'name': 'ID', 'value': 'D3-x](https://example.org/)'}])
        self.assertNotIn('d3fend.mitre.org/technique/', text)

    def test_a_technique_without_countermeasures(self):
        result, text, _ = _run(['T1659'], _answer([], name='Content Injection'))
        self.assertEqual(len(result['responses']), 1)
        self.assertIn('| **Name** | `Content Injection` |', text)
        self.assertIn('| **Countermeasures** | `0` |', text)
        self.assertIn('_D3FEND maps no countermeasure to this technique._', text)

    def test_an_answer_without_the_technique_name(self):
        _, text, _ = _run(['T1055'], {'off_to_def': {'results': {'bindings': []}}})
        self.assertNotIn('**Name**', text)
        self.assertIn('| **Countermeasures** | `0` |', text)


class ReplyTests(unittest.TestCase):
    def test_no_value(self):
        self.assertEqual(_run([])[1], 'Usage: `@d3fend <ATT&CK technique ID>` (e.g. `@d3fend T1055`).')

    def test_a_value_that_is_no_technique_id_stays_in_its_code_span(self):
        _, text, asked = _run(['a`b @here|x'])
        self.assertEqual(asked, [])
        self.assertEqual(text, 'D3FEND: `ab @here/x` is not a valid ATT&CK technique ID (expected `T<NNNN>` or `T<NNNN>.<NNN>`).')

    def test_a_technique_d3fend_does_not_have(self):
        self.assertEqual(_run(['T9999'], ValueError('an HTML page'), status=404)[1], 'D3FEND has no ATT&CK technique `T9999`.')

    def test_another_status(self):
        self.assertEqual(_run(['T1055'], {}, status=500)[1], 'D3FEND answered HTTP 500 for `T1055`.')

    def test_failed_answers(self):
        for payload, status, reply in (
                (ValueError('not JSON'), 200, 'D3FEND sent an answer for `T1055` that is not JSON.'),
                ({'off_to_def': {}}, 200, 'D3FEND sent no list of countermeasures for `T1055`. Its API may have changed.'),
                ([], 200, 'D3FEND sent no list of countermeasures for `T1055`. Its API may have changed.'),
                ('refused', 200, 'The D3FEND lookup failed; see the bot log for details.')):
            with self.subTest(reply=reply):
                self.assertEqual(_run(['T1055'], payload, status=status)[1], reply)


if __name__ == '__main__':
    unittest.main()
