"""ipinfo shows where an address is and whose network it is in, as a card, with the token in a header."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# ipinfo.io's answer for 8.8.8.8 on 2026-12-15, without a token.
RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'ipinfo.json').read_text())['answer']
# Its answer for 10.0.0.1 the same day, whole.
BOGON = {'ip': '10.0.0.1', 'bogon': True}


def _run(value, payload=RECORDED, status=200, token=None):
    """process() with the API answering `payload`: (its rendered text, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.ipinfo.command')
        if token is not None:
            command.settings.APIURL['ipinfo']['key'] = token
        wire.calls, wire.status, wire.payload = [], status, payload
        result = command.process('@ipinfo', 'soc', 'alice', [value], [], None)
        return '\n'.join(m['text'] for m in to_legacy(result)['messages']), wire.calls


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **') or line.startswith('| ***')]


class RecordedTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        text, calls = _run('8.8.8.8')
        self.assertEqual([call['url'] for call in calls], ['https://ipinfo.io/8.8.8.8'])
        self.assertTrue(text.startswith('**IPinfo**\n\nLookup of `8.8.8.8`:'))
        self.assertEqual(_rows(text), [
            '| ***Location*** |  |',
            '| **Country** | :flag-us: `US` |',
            '| **City** | `Mountain View` |',
            '| **Region** | `California` |',
            '| **Postal Code** | `94043` |',
            '| **Timezone** | `America/Los_Angeles` |',
            '| **Coordinates** | `38.0088, -122.1175` |',
            '| ***Network*** |  |',
            '| **Hostname** | `dns.google` |',
            '| **Organisation** | `AS15169 Google LLC` |',
            '| **Anycast** | `Yes` |',
        ])

    def test_a_private_address_is_said_to_be_one(self):
        # It showed "Unknown City", "Unknown Region" and so on.
        text, _ = _run('10.0.0.1', BOGON)
        self.assertEqual(text, 'ipinfo: `10.0.0.1` is a bogon address (private or reserved), with no location or network.')

    def test_fields_the_answer_lacks_are_left_out(self):
        answer = {key: value for key, value in RECORDED.items() if key in ('ip', 'country', 'org')}
        text, _ = _run('8.8.8.8', answer)
        self.assertEqual(_rows(text), ['| ***Location*** |  |', '| **Country** | :flag-us: `US` |',
                                       '| ***Network*** |  |', '| **Organisation** | `AS15169 Google LLC` |'])

    def test_a_country_that_is_no_code_has_no_flag(self):
        text, _ = _run('8.8.8.8', dict(RECORDED, country='x`y'))
        self.assertIn('| **Country** | `xy` |', text)


class TokenTests(unittest.TestCase):
    def test_the_token_goes_in_a_header_not_the_url(self):
        # It was sent as ?token= in the URL (R3).
        _, calls = _run('8.8.8.8', token='t-123')
        self.assertEqual(calls[0]['url'], 'https://ipinfo.io/8.8.8.8')
        self.assertIn('"Authorization": "Bearer t-123"', calls[0]['carried'])

    def test_without_a_token_it_asks_without_one(self):
        # The placeholder was sent as the token, which ipinfo refuses; without one it answers, at a lower limit.
        for token in ('<your-token>', '', None):
            with self.subTest(token=token):
                with harness._isolated(REPO_ROOT) as wire:
                    command = importlib.import_module('commands.ipinfo.command')
                    command.settings.APIURL['ipinfo']['key'] = token
                    wire.calls, wire.payload = [], RECORDED
                    command.process('@ipinfo', 'soc', 'alice', ['8.8.8.8'], [], None)
                    self.assertNotIn('Authorization', wire.calls[0]['carried'])
                    self.assertEqual(wire.calls[0]['url'], 'https://ipinfo.io/8.8.8.8')


class RefusedTests(unittest.TestCase):
    def test_what_is_not_an_address_is_not_asked(self):
        # Anything went into the URL's path and, unescaped, into the reply.
        for value in ('example.com', '8.8.8.8/json?x', 'd41d8cd98f00b204e9800998ecf8427e', 'fe80::1%`@all`', '8.8.8.0/24'):
            with self.subTest(value=value):
                self.assertEqual(_run(value), ('', []))

    def test_written_forms_of_an_address(self):
        for typed, asked in (('8[.]8[.]8[.]8', '8.8.8.8'), ('2001:4860:4860:0::8888', '2001:4860:4860::8888')):
            with self.subTest(typed=typed):
                self.assertEqual(_run(typed)[1][0]['url'], f'https://ipinfo.io/{asked}')

    def test_every_failed_answer_gets_a_reply(self):
        for status, payload, expected in (
                (429, {}, 'ipinfo: rate-limited (HTTP 429).'),
                (403, {}, 'ipinfo refused the token (HTTP 403).'),
                (500, {}, 'ipinfo returned HTTP 500.'),
                (200, ValueError('not JSON'), 'ipinfo returned a non-JSON response.'),
                (200, [], 'ipinfo has no data for `8.8.8.8`.'),
                (200, {'ip': '8.8.8.8'}, 'ipinfo has no data for `8.8.8.8`.')):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run('8.8.8.8', payload, status)[0], expected)


if __name__ == '__main__':
    unittest.main()
