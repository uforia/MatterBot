"""abuseipdb shows AbuseIPDB's record of an address or a range as a card, also without a country (#391)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# The answer for 10.0.0.1 as quoted in #391, with the fields it leaves out filled in as null or empty.
RESERVED = {'data': {'ipAddress': '10.0.0.1', 'isPublic': False, 'ipVersion': 4, 'isWhitelisted': False,
                     'abuseConfidenceScore': 0, 'countryCode': None, 'countryName': None, 'usageType': 'Reserved',
                     'isp': None, 'domain': None, 'hostnames': [], 'isTor': False, 'totalReports': 244,
                     'numDistinctUsers': 60, 'lastReportedAt': None, 'reports': []}}
PUBLIC = {'data': {'ipAddress': '203.0.113.7', 'isWhitelisted': None, 'abuseConfidenceScore': 87, 'countryCode': 'NL',
                   'countryName': 'Netherlands', 'usageType': 'Data Center/Web Hosting/Transit', 'isp': 'Example Hosting',
                   'hostnames': ['a.example', 'b.example'], 'isTor': True, 'totalReports': 12,
                   'lastReportedAt': '2026-12-12T10:00:00+00:00',
                   'reports': [{'categories': [18, 22]}, {'categories': [22, 99]}, None]}}
BLOCK = {'data': {'networkAddress': '203.0.113.0', 'netmask': '255.255.255.0', 'numPossibleHosts': 254,
                  'addressSpaceDesc': 'Internet', 'reportedAddress': [
                      {'ipAddress': '203.0.113.7', 'numReports': 12}, {'ipAddress': '203.0.113.9', 'numReports': 3},
                      {'ipAddress': '203.0.113.10'}]}}


def _run(params, payload, status=200, configured=True):
    """process() with the API answering `payload`: (the structured result, its rendered text, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.abuseipdb.command')
        if configured:
            harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@abuseipdb', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(m['text'] for m in to_legacy(result)['messages'])
        return result, text, wire.calls


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **') or line.startswith('| ***')]


class AddressTests(unittest.TestCase):
    def test_the_card(self):
        result, text, calls = _run(['203.0.113.7'], PUBLIC)
        self.assertEqual([call['url'] for call in calls], ['https://api.abuseipdb.com/api/v2/check'])
        self.assertIn('"ipAddress": "203.0.113.7"', calls[0]['params'])
        self.assertTrue(text.startswith('**AbuseIPDB**\n\nAbuseIPDB lookup for `203.0.113.7`:'))
        self.assertEqual(_rows(text), [
            '| **Abuse Confidence** | `87%` |',
            '| **Reports** | `12` |',
            '| **Last Reported** | `2026-12-12T10:00:00+00:00` |',
            '| **Categories** | `99, Brute-force, SSH abuse` |',  # 99: a category the module does not know yet
            '| **Whitelisted** | `Unknown` |',
            '| **Tor** | `Yes` |',
            '| ***Network*** |  |',
            '| **Hostnames** | `a.example, b.example` |',
            '| **Usage** | `Data Center/Web Hosting/Transit` |',
            '| **ISP** | `Example Hosting` |',
            '| **Country** | :flag-nl: `Netherlands` |',
        ])

    def test_an_address_without_a_country_gets_its_record(self):
        _, text, _ = _run(['10.0.0.1'], RESERVED)
        self.assertEqual(_rows(text), [
            '| **Abuse Confidence** | `0%` |',
            '| **Reports** | `244` |',
            '| **Whitelisted** | `No` |',
            '| **Tor** | `No` |',
            '| ***Network*** |  |',
            '| **Usage** | `Reserved` |',
        ])
        self.assertNotIn('None', text)

    def test_fields_that_are_null_where_a_list_is_expected(self):
        _, text, _ = _run(['10.0.0.1'], {'data': dict(RESERVED['data'], hostnames=None, reports=None)})
        self.assertIn('| **Reports** | `244` |', text)
        self.assertNotIn('failed', text)

    def test_the_colour_follows_abuseipdbs_own_thresholds(self):
        # Under 25% AbuseIPDB keeps an address off its blacklist; it recommends 75% to 100% for blocking.
        for score, tone in ((0, None), (24, None), (25, 'warning'), (74, 'warning'), (75, 'danger'), (100, 'danger'), (None, None)):
            with self.subTest(score=score):
                result, _, _ = _run(['203.0.113.7'], {'data': dict(PUBLIC['data'], abuseConfidenceScore=score)})
                self.assertEqual(result['responses'][0].get('tone'), tone)

    def test_the_days_are_asked_for_and_shown(self):
        _, text, calls = _run(['203.0.113.7', '30'], PUBLIC)
        self.assertIn('"maxAgeInDays": "30"', calls[0]['params'])
        self.assertIn('AbuseIPDB lookup for `203.0.113.7`, the last 30 days:', text)

    def test_days_that_are_not_1_to_365_are_refused(self):
        # They went into the heading unescaped: `@abuseipdb 192.0.2.1 `@all`` put a mention in it.
        for days in ('0', '366', '-1', '30d', '`@all`'):
            with self.subTest(days=days):
                _, text, calls = _run(['203.0.113.7', days], PUBLIC)
                self.assertEqual(text, 'AbuseIPDB takes the number of days as a whole number from 1 to 365.')
                self.assertEqual(calls, [])

    def test_written_forms_of_an_address(self):
        for typed, asked in (('203.0.113[.]7', '203.0.113.7'), ('203.0.113.7:443', '203.0.113.7'),
                             ('[2001:db8::1]', '2001:db8::1'), ('2001:DB8:0::1', '2001:db8::1')):
            with self.subTest(typed=typed):
                _, _, calls = _run([typed], PUBLIC)
                self.assertIn(f'"ipAddress": "{asked}"', calls[0]['params'])


class RangeTests(unittest.TestCase):
    def test_the_card(self):
        result, text, calls = _run(['203.0.113.7/24'], BLOCK)
        self.assertEqual([call['url'] for call in calls], ['https://api.abuseipdb.com/api/v2/check-block'])
        self.assertIn('"network": "203.0.113.0/24"', calls[0]['params'])
        self.assertTrue(text.startswith('**AbuseIPDB**\n\nAbuseIPDB lookup for `203.0.113.0/24`:'))
        self.assertEqual(_rows(text), [
            '| **Network Address** | `203.0.113.0` |',
            '| **Netmask** | `255.255.255.0` |',
            '| **Possible Hosts** | `254` |',
            '| **Usage** | `Internet` |',
            '| **Reported Addresses** | `3` |',
            '| **Reports** | `15` |',  # an address without numReports counts as none, where it failed the lookup
        ])
        self.assertNotIn('tone', result['responses'][0])


class RefusedTests(unittest.TestCase):
    def test_what_is_not_an_address_or_range_is_not_asked(self):
        # The IPv6 check had no end anchor, and took a zone: text after a valid address went into the heading.
        for value in ('example.com', '2001:db8::1`@all`', 'fe80::1%eth0', 'fe80::1%`@all`', '192.0.2.0/33'):
            with self.subTest(value=value):
                result, _, calls = _run([value], PUBLIC)
                self.assertEqual((result, calls), ({'messages': []}, []))

    def test_every_failed_answer_gets_a_reply(self):
        for status, payload, expected in (
                (422, {'errors': [{'detail': 'The ip address must be a valid IPv4 or IPv6 address (e.g. 8.8.8.8 or 2001:4860:4860::8888).', 'status': 422}]},
                 'AbuseIPDB could not look up `203.0.113.7` (HTTP 422): `The ip address must be a valid IPv4 or IPv6 address (e.g. 8.8.8.8 or 2001:4860:4860::8888).`'),
                (401, {'errors': [{'detail': 'Authentication failed. Your API key is either missing, incorrect, or revoked.'}]},
                 'AbuseIPDB could not look up `203.0.113.7` (HTTP 401): `Authentication failed. Your API key is either missing, incorrect, or revoked.`'),
                (429, {}, 'AbuseIPDB: rate-limited (HTTP 429).'),
                (500, ValueError('not JSON'), 'AbuseIPDB could not look up `203.0.113.7` (HTTP 500).'),
                (200, {'data': []}, 'AbuseIPDB could not look up `203.0.113.7` (HTTP 200).'),
                (200, {'errors': [{'detail': 'a`b|c\nd'}]}, 'AbuseIPDB could not look up `203.0.113.7` (HTTP 200): `ab/c d`')):
            with self.subTest(status=status):
                self.assertEqual(_run(['203.0.113.7'], payload, status)[1], expected)

    def test_an_empty_record_gets_a_reply(self):
        _, text, _ = _run(['203.0.113.7'], {'data': {}})
        self.assertEqual(text, 'AbuseIPDB has no data for `203.0.113.7`.')

    def test_not_configured(self):
        _, text, calls = _run(['203.0.113.7'], PUBLIC, configured=False)
        self.assertEqual(text, 'Error: the AbuseIPDB module requires a valid API key.')
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
