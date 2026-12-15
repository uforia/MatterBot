"""crtsh shows the newest certificate per common name crt.sh has for a domain, one line each in a card.

crt.sh entries are not uniform, and it no longer sends `entry_timestamp`: a missing
field must not lose the whole lookup.
"""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# The first 15 entries of crt.sh's answer for abuse.ch on 2026-12-15 (see its note).
RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'crtsh.json').read_text())


def _run(payload, query='example.com', entries=None):
    """process() with crt.sh answering `payload`: (the result, the rendered message or None, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.crtsh.command')
        if entries is not None:
            command.settings.ENTRIES = entries
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, payload, None
        result = command.process('@crtsh', 'soc', 'alice', [query], [], None)
        messages = to_legacy(result)['messages']
        return result, (messages[0] if messages else None), [call['url'] for call in wire.calls]


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| `')]


FULL = {'issuer_name': 'C=US, O=CA One, CN=R1', 'common_name': 'a.example.com',
        'entry_timestamp': '2026-01-02T00:00:00', 'not_before': '2026-01-01T00:00:00', 'not_after': '2026-04-01T00:00:00'}
NO_TIMESTAMP = {'issuer_name': 'CA Two', 'common_name': 'b.example.com',
                'not_before': '2025-01-01T00:00:00', 'not_after': '2025-04-01T00:00:00'}
NULL_TIMESTAMP = dict(NO_TIMESTAMP, common_name='c.example.com', entry_timestamp=None)


class CrtshTests(unittest.TestCase):
    def test_the_recorded_answer_one_row_per_common_name(self):
        _, message, urls = _run(RECORDED['answer'], query='abuse.ch')
        self.assertEqual(urls, ['https://crt.sh/json?q=abuse.ch'])
        self.assertTrue(message['text'].startswith(
            '**crt.sh**\n\nThe newest certificate per common name for `abuse.ch` (6 of 6 names):'))
        self.assertIn('| Common Name | Issuer | Valid |', message['text'])
        self.assertEqual(_rows(message), [
            '| `*.abuse.ch` | `SwissSign AG` | `2026-08-28 to 2027-03-14` |',
            '| `threatfox.abuse.ch` | `Google Trust Services` | `2026-08-28 to 2026-11-26` |',
            '| `mb-api.abuse.ch` | `Google Trust Services` | `2026-08-22 to 2026-11-20` |',
            '| `threatfox-api.abuse.ch` | `Google Trust Services` | `2026-08-21 to 2026-11-19` |',
            '| `yaraify-api.abuse.ch` | `Google Trust Services` | `2026-07-29 to 2026-10-27` |',
            '| `gcs-prx.abuse.ch` | `Google Trust Services` | `2026-07-21 to 2026-10-19` |',
        ])
        self.assertEqual(message['card']['attachments'][0]['text'].split('\n')[0],
                         '- **Common Name**: `*.abuse.ch` · **Issuer**: `SwissSign AG` · **Valid**: `2026-08-28 to 2027-03-14`')

    def test_at_most_entries_names_are_shown(self):
        _, message, _ = _run(RECORDED['answer'], query='abuse.ch', entries=2)
        self.assertIn('(2 of 6 names):', message['text'])
        self.assertEqual(len(_rows(message)), 2)

    def test_an_entry_without_a_timestamp_does_not_lose_the_lookup(self):
        _, message, _ = _run([NO_TIMESTAMP, FULL, NULL_TIMESTAMP])
        self.assertEqual([row.split('`')[1] for row in _rows(message)], ['a.example.com', 'b.example.com', 'c.example.com'])
        self.assertIn('| `a.example.com` | `CA One` | `2026-01-01 to 2026-04-01` |', _rows(message))
        self.assertIn('| `b.example.com` | `CA Two` | `2025-01-01 to 2025-04-01` |', _rows(message))

    def test_an_entry_without_dates_shows_na(self):
        _, message, _ = _run([{'common_name': 'd.example.com'}])
        self.assertEqual(_rows(message), ['| `d.example.com` | `Unknown Issuer` | `N/A to N/A` |'])

    def test_a_non_object_entry_is_skipped(self):
        _, message, _ = _run(['unexpected', FULL])
        self.assertEqual([row.split('`')[1] for row in _rows(message)], ['a.example.com'])

    def test_an_answer_without_certificates_says_so(self):
        self.assertEqual(_run({'error': 'rate limited'})[1]['text'], 'crt.sh sent no list of certificates for `example.com`.')
        for payload in ([], [{'issuer_name': 'x'}], ['x']):
            with self.subTest(payload=payload):
                self.assertEqual(_run(payload)[1]['text'], 'crt.sh has no certificates for `example.com`.')

    def test_anything_but_a_domain_asks_nothing(self):
        for query in ('not a domain', 'https://example.com/', 'example.com`', 'example.com\n'):
            with self.subTest(query=query):
                self.assertEqual(_run([FULL], query=query)[0::2], ({'messages': []}, []))

    # Certificate names are chosen by whoever asked for the certificate.
    def test_certificate_text_stays_in_its_code_span(self):
        hostile = dict(FULL, common_name='x` @all | [y](https://evil.example)\nz', issuer_name='O=Evil` CA|x, CN=e')
        _, message, _ = _run([hostile])
        self.assertEqual(_rows(message), ['| `x @all / [y](https://evil.example) z` | `Evil CA/x` | `2026-01-01 to 2026-04-01` |'])


if __name__ == '__main__':
    unittest.main()
