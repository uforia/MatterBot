"""threatrip shows ThreatRip's record of an indicator as a card."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

RECORD = {'data': {'severity': 'low', 'score': {'value': 10}, 'first_seen': '2020-01-01', 'last_seen': '2026-12-01',
                   'actor': ['APT-X', 'APT-Y'], 'malware': 'Example', 'tags': ['dns', 'resolver']}}


def _run(value, payload=RECORD, status=200, configured=True, settings=None):
    """process() with the API answering `payload`: (its rendered text, the URLs asked)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.threatrip.command')
        if configured:
            harness._set_keys(command.settings)
        for name, setting in (settings or {}).items():
            setattr(command.settings, name, setting)
        wire.calls, wire.status, wire.payload = [], status, payload
        result = command.process('@threatrip', 'soc', 'alice', [value], [], None)
        return '\n\n'.join(message['text'] for message in to_legacy(result)['messages']), [call['url'] for call in wire.calls]


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **')]


class RecordTests(unittest.TestCase):
    def test_the_card(self):
        text, urls = _run('192.0.2.1')
        self.assertEqual(urls, ['https://api.threat.rip/v1/ip/192.0.2.1'])
        self.assertTrue(text.startswith('**ThreatRip**\n\nThreatRip record for `192.0.2.1` (IP):'))
        self.assertEqual(_rows(text), [
            '| **Severity** | `low` |',
            '| **Risk Score** | `10` |',
            '| **First Seen** | `2020-01-01` |',
            '| **Last Seen** | `2026-12-01` |',
            '| **Actor** | `APT-X, APT-Y` |',
            '| **Malware** | `Example` |',
            '| **Tags** | `dns, resolver` |',
        ])

    def test_each_wrapping_of_the_record_is_read(self):
        for payload in (RECORD['data'], {'result': RECORD['data']}, {'record': [RECORD['data']]}, [RECORD['data']]):
            with self.subTest(payload=payload):
                text, _ = _run('192.0.2.1', payload)
                self.assertIn('| **Severity** | `low` |', text)

    def test_a_score_of_zero_is_shown(self):
        text, _ = _run('192.0.2.1', {'risk_score': 0})
        self.assertIn('| **Risk Score** | `0` |', text)

    def test_tags_past_the_limit_are_counted(self):
        text, _ = _run('192.0.2.1', {'tags': ['a', 'b', 'c']}, settings={'MAX_TAGS': 2})
        self.assertIn('| **Tags** | `a, b, …(+1)` |', text)

    def test_long_values_are_cut(self):
        text, _ = _run('192.0.2.1', {'malware': 'x' * 300})
        self.assertIn(f"| **Malware** | `{'x' * 199}…` |", text)

    def test_each_kind_of_indicator(self):
        for value, url in (('example.com', 'domain/example.com'),
                           ('hxxps://example[.]com/a', 'url/https%3A%2F%2Fexample.com%2Fa'),
                           ('D41D8CD98F00B204E9800998ECF8427E', 'hash/d41d8cd98f00b204e9800998ecf8427e')):
            with self.subTest(value=value):
                _, urls = _run(value)
                self.assertEqual(urls, [f'https://api.threat.rip/v1/{url}'])

    def test_a_backtick_in_a_url_stays_out_of_the_reply(self):
        # On main the "no record" and "unrecognised" replies echoed it as typed: `https://example.com/`@all``.
        for status, payload in ((200, RECORD), (404, {}), (200, [])):
            with self.subTest(status=status, payload=payload):
                text, urls = _run('https://example.com/`@all`', payload, status)
                self.assertEqual(len(urls), 1)
                self.assertIn('`https://example.com/@all`', text)
                self.assertEqual(text.count('`') % 2, 0)


class RefusedTests(unittest.TestCase):
    def test_what_it_cannot_read_is_not_asked(self):
        # ipaddress takes an IPv6 zone of any text, a backtick too.
        for value in ('fe80::1%eth0', 'fe80::1%`@all`', 'example.com\n/x', 'not a thing'):
            with self.subTest(value=value):
                self.assertEqual(_run(value), ('', []))

    def test_every_failed_answer_gets_a_reply(self):
        for status, payload, expected in (
                (404, {}, 'ThreatRip: no record for `192.0.2.1` (IP).'),
                (429, {}, 'ThreatRip: rate-limited (HTTP 429).'),
                (500, {}, 'ThreatRip returned HTTP 500.'),
                (200, [], 'ThreatRip: unrecognised response shape for `192.0.2.1`.'),
                (200, {}, 'ThreatRip: unrecognised response shape for `192.0.2.1`.'),
                (200, {"data": {"tags": []}}, 'ThreatRip: unrecognised response shape for `192.0.2.1`.'),
                (200, ['text'], 'ThreatRip: unrecognised response shape for `192.0.2.1`.')):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run('192.0.2.1', payload, status)[0], expected)

    def test_not_configured(self):
        text, urls = _run('192.0.2.1', configured=False)
        self.assertTrue(text.startswith('ThreatRip is not configured.'))
        self.assertEqual(urls, [])


if __name__ == '__main__':
    unittest.main()
