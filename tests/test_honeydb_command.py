"""honeydb shows what HoneyDB's honeypots saw of an address, as a card."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

THREAT_INFO = {'count': 12, 'last_seen': '2026-12-01', 'ports': [22, 23], 'services': ['ssh', 'telnet']}
HISTORY = [{'date': '2026-12-01', 'count': 3, 'ports': [22], 'services': ['ssh']},
           {'date': '2026-11-30', 'count': 9, 'ports': [], 'services': ['telnet']}]


def _run(params, payload=THREAT_INFO, status=200, configured=True, settings=None):
    """process() with the API answering `payload`: (the structured result, its first rendered message, the URLs asked)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.honeydb.command')
        if configured:
            harness._set_keys(command.settings)
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        wire.calls, wire.status, wire.payload = [], status, payload
        result = command.process('@honeydb', 'soc', 'alice', list(params), [], None)
        messages = to_legacy(result)['messages']
        return result, (messages[0] if messages else None), [call['url'] for call in wire.calls]


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| ')]


class ThreatInfoTests(unittest.TestCase):
    def test_the_card(self):
        result, message, urls = _run(['8.8.8.8'])
        self.assertEqual(urls, ['https://honeydb.io/api/threat-info/8.8.8.8'])
        self.assertTrue(message['text'].startswith('**HoneyDB**\n\nHoneyDB threat-info for `8.8.8.8`:'))
        self.assertEqual(_rows(message)[2:], [
            '| **Hits** | `12` |',
            '| **Last Seen** | `2026-12-01` |',
            '| **Ports** | `22, 23` |',
            '| **Services** | `ssh, telnet` |',
            '| **Report** | [HoneyDB IP report](https://honeydb.io/explore/8.8.8.8) |',
        ])
        self.assertIn('card', message)

    def test_an_address_the_honeypots_saw_is_amber(self):
        for count in (12, '12'):
            with self.subTest(count=count):
                result, _, _ = _run(['8.8.8.8'], dict(THREAT_INFO, count=count))
                self.assertEqual(result['responses'][0].get('tone'), 'warning')
        for count in (0, '0', None, 'many'):
            with self.subTest(count=count):
                result, _, _ = _run(['8.8.8.8'], dict(THREAT_INFO, count=count))
                self.assertNotIn('tone', result['responses'][0])

    def test_a_one_element_list_is_read_as_the_object(self):
        _, message, _ = _run(['8.8.8.8'], [THREAT_INFO])
        self.assertIn('| **Hits** | `12` |', message['text'])

    def test_long_lists_are_cut_at_fifty(self):
        _, message, _ = _run(['8.8.8.8'], dict(THREAT_INFO, ports=list(range(1, 54))))
        self.assertIn(', 50, …(+3)` |', message['text'])

    def test_an_ipv6_address_is_written_as_python_writes_it(self):
        _, message, urls = _run(['2001:DB8:0::1'])
        self.assertEqual(urls, ['https://honeydb.io/api/threat-info/2001%3Adb8%3A%3A1'])
        self.assertIn('[HoneyDB IP report](https://honeydb.io/explore/2001:db8::1)', message['text'])


class HistoryTests(unittest.TestCase):
    def test_the_table(self):
        for params in (['history', '8.8.8.8'], ['8.8.8.8', 'history']):
            with self.subTest(params=params):
                _, message, urls = _run(params, HISTORY)
                self.assertEqual(urls, ['https://honeydb.io/api/ip-history/8.8.8.8'])
                self.assertIn('HoneyDB IP history for `8.8.8.8`, 2 of 2 records:', message['text'])
                self.assertIn('| `2026-11-30` | `9` | `—` | `telnet` |', message['text'])
                self.assertTrue(message['text'].rstrip().endswith(
                    'Reference: [HoneyDB IP report](https://honeydb.io/explore/8.8.8.8)'))

    def test_days_past_the_limit_are_counted(self):
        _, message, _ = _run(['history', '8.8.8.8'], HISTORY, settings={'MAX_HISTORY_ROWS': 1})
        self.assertIn('2026-12-01', message['text'])
        self.assertNotIn('2026-11-30', message['text'])
        self.assertIn('_…truncated; 1 earlier day(s) not shown._', message['text'])
        self.assertIn('1 of 2 records', message['text'])


class RefusedTests(unittest.TestCase):
    def test_what_is_not_an_address_is_not_asked(self):
        # ipaddress takes an IPv6 zone of any text, a backtick too: it would end the code span the reply echoes it in.
        for value in ('example.com', 'fe80::1%eth0', 'fe80::1%`@all`'):
            with self.subTest(value=value):
                result, message, urls = _run([value])
                self.assertEqual((message, urls), (None, []))

    def test_every_failed_answer_gets_a_reply(self):
        for status, payload, expected in (
                (404, {}, 'HoneyDB: no `threat-info` records for `8.8.8.8`.'),
                (200, [], 'HoneyDB: no `threat-info` records for `8.8.8.8`.'),
                (200, 'text', 'HoneyDB: no `threat-info` records for `8.8.8.8`.'),
                (401, {}, 'HoneyDB: authentication failed — check `id`/`key`.'),
                (500, {}, 'HoneyDB returned HTTP 500 for `threat-info`.')):
            with self.subTest(status=status, payload=payload):
                _, message, _ = _run(['8.8.8.8'], payload, status)
                self.assertEqual(message['text'], expected)

    def test_a_history_without_days_gets_a_reply(self):
        _, message, _ = _run(['history', '8.8.8.8'], [])
        self.assertEqual(message['text'], 'HoneyDB: no `history` records for `8.8.8.8`.')

    def test_not_configured(self):
        _, message, urls = _run(['8.8.8.8'], configured=False)
        self.assertTrue(message['text'].startswith('HoneyDB is not configured.'))
        self.assertEqual(urls, [])


if __name__ == '__main__':
    unittest.main()
