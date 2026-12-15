"""onionlookup shows what the AIL Onion-Lookup knows about an onion address, as one card."""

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

# The live API's answers for DuckDuckGo's and the Tor Project's onions, on 2026-12-15. They are
# not in tests/fixtures/commands: the harness's R4 would ask the module about example.com.
FIXTURES = REPO_ROOT / 'tests' / 'fixtures' / 'onionlookup'
RECORDED = json.loads((FIXTURES / 'duckduckgo.json').read_text())
TOR_PROJECT = json.loads((FIXTURES / 'torproject.json').read_text())
ANSWER, ONION = RECORDED['answer'], RECORDED['query']


def _run(value, payload=None, status=200, raise_exc=None):
    """process() with the API answering `payload`: (the rendered message or None, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.onionlookup.command')
        wire.calls, wire.status, wire.raise_exc = [], status, raise_exc
        wire.payload = ANSWER if payload is None else payload
        result = command.process('@onionlookup', 'soc', 'alice', [value], [], None)
        messages = to_legacy(result)['messages'] if result else []
        return (messages[0] if messages else None), [call['url'] for call in wire.calls]


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| **') or line.startswith('| ***')]


class OnionlookupTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        message, urls = _run(ONION)
        self.assertEqual(urls, [f'https://onion.ail-project.org/api/lookup/{ONION}'])
        self.assertTrue(message['text'].startswith(f'**Onion-Lookup**\n\nLookup of `{ONION}`:'))
        rows = _rows(message)
        self.assertEqual(rows[:6], [
            '| ***Seen*** |  |',
            '| **First Seen** | `May 05, 2023` |',
            '| **Last Seen** | `November 01, 2026` |',
            '| ***Content*** |  |',
            '| **Languages** | `en` |',
            '| **Infoleak Tags** | `Whois Tool, Onion, Mail, Base64` |',
        ])
        self.assertTrue(rows[6].startswith('| **Page Titles** | `DuckDuckGo Privacy Pro · DuckDuckGo Settings · '))
        self.assertTrue(rows[6].endswith(' · DuckDuckGo Terms of Service and 14 more` |'))
        self.assertEqual(len(rows), 7)
        fields = message['card']['attachments'][0]['fields']
        self.assertEqual([field['title'] for field in fields if not field['value']], ['Seen', 'Content'])

    def test_the_tor_project_in_28_languages(self):
        message, _ = _run(TOR_PROJECT['query'], TOR_PROJECT['answer'])
        rows = _rows(message)
        self.assertIn('| **Languages** | `cs, hu, tr, sw, ko, is, ga, it, pt, ru, zh, fa, en, ca, uk, fr, sq, ka, km, '
                      'el, pl, vi, ja, ar, de, es, be, nl` |', rows)
        self.assertTrue(rows[-1].startswith('| **Page Titles** | `Tor Project ¦ Çevrimiçi anonimlik · '))
        self.assertTrue(rows[-1].endswith(' and 32 more` |'))

    def test_language_codes_are_shown_as_codes_not_as_flags(self):
        # Language codes are no country codes: uk is Ukrainian, ca Catalan, ar Arabic, be Belarusian.
        message, _ = _run(ONION, dict(ANSWER, languages=['uk', 'ca', 'ar', 'be', 'en']))
        self.assertIn('| **Languages** | `uk, ca, ar, be, en` |', _rows(message))
        self.assertNotIn(':flag-', message['text'])

    def test_a_url_or_a_subdomain_is_looked_up_by_its_onion_address(self):
        for value in (f'http://{ONION}/about', f'hxxps://www.{ONION.upper()}:443/', f'[{ONION}]', f'{ONION}/../../x'):
            with self.subTest(value=value):
                self.assertEqual(_run(value)[1], [f'https://onion.ail-project.org/api/lookup/{ONION}'])

    def test_anything_but_an_onion_address_asks_nothing(self):
        for value in ('example.com', 'short.onion', ONION.replace('.onion', '.onion.example.com'), f'x{ONION}'):
            with self.subTest(value=value):
                self.assertEqual(_run(value), (None, []))

    def test_an_unknown_onion_and_a_failed_lookup(self):
        self.assertEqual(_run(ONION, [404])[0]['text'], f'Onion domain `{ONION}` not found!')
        for status in (403, 429, 500):
            with self.subTest(status=status):
                self.assertIn('Failed Onion-Lookup', _run(ONION, {}, status=status)[0]['text'])

    def test_an_answer_without_any_field(self):
        for answer in ({'id': ONION}, [], ['x']):
            with self.subTest(answer=answer):
                self.assertEqual(_run(ONION, answer)[0]['text'], f'Onion-Lookup has no data for `{ONION}`.')

    def test_a_date_that_is_no_date_is_shown_as_sent(self):
        self.assertIn('| **First Seen** | `soon` |', _rows(_run(ONION, dict(ANSWER, first_seen='soon'))[0]))

    def test_an_error_on_the_wire_is_reported_without_its_text(self):
        message, _ = _run(ONION, raise_exc=RuntimeError('boom'))
        self.assertEqual(message['text'], 'The onion lookup failed; see the bot log for details.')

    # Titles and tags are whatever the onion site and the crawler put there.
    def test_site_text_stays_in_its_code_span(self):
        answer = copy.deepcopy(ANSWER)
        answer['titles'] = ['Shop` @all | [x](https://evil.example)\nrow']
        answer['tags'] = ['bad` @here|type:x="y"', 'infoleak:z="a`b"']
        rows = _rows(_run(ONION, answer)[0])
        self.assertIn('| **Page Titles** | `Shop @all ¦ [x](https://evil.example) row` |', rows)
        self.assertIn('| **Tags** | `Y` |', rows)
        self.assertIn('| **Infoleak Tags** | `AB` |', rows)


if __name__ == '__main__':
    unittest.main()
