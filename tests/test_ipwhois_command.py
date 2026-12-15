"""ipwhois shows ipwho.is's location and network for an IPv4 address as one card."""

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

RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'ipwhois.json').read_text())
ANSWER = RECORDED['answer']


def _run(value, payload=None, status=200, raise_exc=None, key=None):
    """process() with the API answering `payload`: (the rendered message or None, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.ipwhois.command')
        if key:
            command.settings.APIURL['ipwhois']['key'] = key
        wire.calls, wire.status, wire.raise_exc = [], status, raise_exc
        wire.payload = ANSWER if payload is None else payload
        result = command.process('@ipwhois', 'soc', 'alice', [value], [], None)
        message = to_legacy(result)['messages'][0] if result else None
        return message, wire.calls


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| **') or line.startswith('| ***')]


def _headers(message):
    return [field['title'] for field in message['card']['attachments'][0]['fields'] if not field['value']]


class IpwhoisTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        message, calls = _run('8.8.8.8')
        self.assertEqual([call['url'] for call in calls], ['https://ipwho.is/8.8.8.8'])
        self.assertTrue(message['text'].startswith('**IPWHOIS**\n\nLookup of `8.8.8.8`:'))
        self.assertEqual(_rows(message), [
            '| ***Location*** |  |',
            '| **Country** | :flag-us: `United States` |',
            '| **Region** | `California` |',
            '| **City** | `San Jose` |',
            '| **Postal Code** | `95025` |',
            '| **Continent** | `North America` |',
            '| **Timezone** | `America/Los_Angeles (UTC -08:00)` |',
            '| **Coordinates** | `37.3393939, -121.8949553` |',
            '| ***Network*** |  |',
            '| **ASN** | `AS15169` |',
            '| **Organisation** | `Google LLC` |',
            '| **Domain** | `google.com` |',
        ])
        self.assertEqual(_headers(message), ['Location', 'Network'])

    def test_a_defanged_address_with_a_port_is_looked_up_as_the_address(self):
        message, calls = _run('8[.]8[.]8[.]8:443')
        self.assertEqual([call['url'] for call in calls], ['https://ipwho.is/8.8.8.8'])
        self.assertIn('Lookup of `8.8.8.8`:', message['text'])

    def test_anything_but_an_ipv4_address_asks_nothing(self):
        for value in ('example.com', '2001:db8::1', '256.1.1.1', '8.8.8.8 @all', '8.8.8.8\n'):
            with self.subTest(value=value):
                self.assertEqual(_run(value), (None, []))

    def test_an_isp_that_is_the_organisation_again_is_shown_once(self):
        answer = copy.deepcopy(ANSWER)
        self.assertEqual(answer['connection']['isp'], answer['connection']['org'])
        answer['connection']['isp'] = 'Other ISP'
        rows = _rows(_run('8.8.8.8', answer)[0])
        self.assertIn('| **ISP** | `Other ISP` |', rows)

    def test_an_as_number_with_its_prefix_keeps_one(self):
        answer = copy.deepcopy(ANSWER)
        answer['connection']['asn'] = 'as15169'
        self.assertIn('| **ASN** | `as15169` |', _rows(_run('8.8.8.8', answer)[0]))

    def test_a_failed_search_and_an_answer_that_is_no_object(self):
        for answer in (dict(ANSWER, success=False), {'message': 'x'}, ['8.8.8.8']):
            with self.subTest(answer=answer):
                self.assertEqual(_run('8.8.8.8', answer)[0]['text'], 'IPWHOIS errored out while searching for `8.8.8.8`')

    def test_an_answer_without_any_field(self):
        answer = {'success': True, 'ip': '8.8.8.8', 'country': '-', 'connection': {'asn': 0}}
        self.assertEqual(_run('8.8.8.8', answer)[0]['text'], 'IPWHOIS has no data for `8.8.8.8`.')

    def test_an_error_on_the_wire_is_reported_without_its_text(self):
        message, _ = _run('8.8.8.8', raise_exc=RuntimeError('https://ipwho.is/?secret'))
        self.assertEqual(message['text'], 'The IPWHOIS lookup failed; see the bot log for details.')

    # The API controls these strings; they must not post mentions, links or table rows.
    def test_api_text_stays_in_its_code_span(self):
        answer = copy.deepcopy(ANSWER)
        answer.update(city='a` @here | b\nc', country='United` States')
        answer['connection']['org'] = 'Org [x](https://evil.example)`'
        rows = _rows(_run('8.8.8.8', answer)[0])
        for expected in ('| **City** | `a @here ¦ b c` |', '| **Country** | `United States` |',
                         '| **Organisation** | `Org [x](https://evil.example)` |'):
            self.assertIn(expected, rows)


if __name__ == '__main__':
    unittest.main()
