"""ripewhois shows RIPEstat's registry records for an IPv4 address as one card, whatever the registry."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'ripewhois.json').read_text())
ANSWER = RECORDED['answer']


def _run(value, payload=None, status=200, raise_exc=None, key=None):
    """process() with the API answering `payload`: (the rendered message or None, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.ripewhois.command')
        if key:
            command.settings.APIURL['ripewhois']['key'] = key
        wire.calls, wire.status, wire.raise_exc = [], status, raise_exc
        wire.payload = ANSWER if payload is None else payload
        result = command.process('@ripewhois', 'soc', 'alice', [value], [], None)
        message = to_legacy(result)['messages'][0] if result else None
        return message, wire.calls


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| **') or line.startswith('| ***')]


def _headers(message):
    return [field['title'] for field in message['card']['attachments'][0]['fields'] if not field['value']]


def _answer(*records, authorities=('ripe',)):
    return {'status': 'ok', 'data': {'authorities': list(authorities), 'irr_records': [],
                                     'records': [[{'key': key, 'value': value} for key, value in record] for record in records]}}


class RipewhoisTests(unittest.TestCase):
    def test_the_recorded_answer_from_arin(self):
        message, calls = _run('8.8.8.8')
        self.assertEqual([call['url'] for call in calls], ['https://stat.ripe.net/data/whois/data.json?resource=8.8.8.8'])
        self.assertTrue(message['text'].startswith('**RIPE WHOIS**\n\nLookup of `8.8.8.8`:'))
        self.assertEqual(_rows(message), [
            '| ***Network*** |  |',
            '| **Range** | `8.8.8.0 - 8.8.8.255` |',
            '| **CIDR** | `8.8.8.0/24` |',
            '| **Origin AS** | `AS15169` |',
            '| ***Owner*** |  |',
            '| **Network Name** | `GOGL` |',
            '| **Organisation** | `Google LLC, Google` |',
            '| **Country** | :flag-us: `US` |',
            '| **Registry** | `ARIN` |',
        ])
        self.assertEqual(_headers(message), ['Network', 'Owner'])

    def test_a_ripe_record_in_lower_case(self):
        answer = _answer([('inetnum', '193.0.0.0 - 193.0.7.255'), ('netname', 'RIPE-NCC'), ('descr', 'RIPE Network Coordination Centre'),
                          ('country', 'NL'), ('origin', '3333')])
        self.assertEqual(_rows(_run('193.0.6.139', answer)[0]), [
            '| ***Network*** |  |',
            '| **Range** | `193.0.0.0 - 193.0.7.255` |',
            '| **Origin AS** | `AS3333` |',
            '| ***Owner*** |  |',
            '| **Network Name** | `RIPE-NCC` |',
            '| **Organisation** | `RIPE Network Coordination Centre` |',
            '| **Country** | :flag-nl: `NL` |',
            '| **Registry** | `RIPE` |',
        ])

    def test_several_countries_are_listed_without_flags(self):
        rows = _rows(_run('8.8.8.8', _answer([('country', 'NL')], [('Country', 'DE')]))[0])
        self.assertIn('| **Country** | `NL, DE` |', rows)

    def test_a_value_in_several_records_is_shown_once(self):
        rows = _rows(_run('8.8.8.8', _answer([('descr', 'Google')], [('OrgName', 'Google'), ('descr', 'Google, Alphabet')]))[0])
        self.assertIn('| **Organisation** | `Google, Alphabet` |', rows)

    def test_an_error_and_an_answer_without_records(self):
        self.assertEqual(_run('8.8.8.8', {'status': 'error'})[0]['text'], 'RIPE WHOIS errored out while searching for `8.8.8.8`')
        for answer in (_answer(authorities=()), {'status': 'ok'}, {'status': 'ok', 'data': {'records': 'x'}}):
            with self.subTest(answer=answer):
                self.assertEqual(_run('8.8.8.8', answer)[0]['text'], 'RIPE WHOIS has no records for `8.8.8.8`.')

    def test_anything_but_an_ipv4_address_asks_nothing(self):
        for value in ('example.com', '2001:db8::1', '999.1.1.1', '8.8.8.8\n'):
            with self.subTest(value=value):
                self.assertEqual(_run(value), (None, []))

    def test_an_error_on_the_wire_is_reported_without_its_text(self):
        message, _ = _run('8.8.8.8', raise_exc=RuntimeError('boom'))
        self.assertEqual(message['text'], 'The RIPE WHOIS lookup failed; see the bot log for details.')

    # The registry text comes from whoever registered the range.
    def test_registry_text_stays_in_its_code_span(self):
        answer = _answer([('descr', 'Evil` @all | [x](https://evil.example)\nrow'), ('country', 'N`L'), ('netname', 'a|b')])
        rows = _rows(_run('8.8.8.8', answer)[0])
        for expected in ('| **Organisation** | `Evil @all ¦ [x](https://evil.example) row` |',
                         '| **Country** | `NL` |', '| **Network Name** | `a¦b` |'):
            self.assertIn(expected, rows)


if __name__ == '__main__':
    unittest.main()
