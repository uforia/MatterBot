"""abuseipdb shows the record of an address AbuseIPDB has no country for (#391)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

# The answer for 10.0.0.1 as quoted in the issue, with the fields it leaves out filled in as null or empty.
RESERVED = {'data': {'ipAddress': '10.0.0.1', 'isPublic': False, 'ipVersion': 4, 'isWhitelisted': False,
                     'abuseConfidenceScore': 0, 'countryCode': None, 'countryName': None, 'usageType': 'Reserved',
                     'isp': None, 'domain': None, 'hostnames': [], 'isTor': False, 'totalReports': 244,
                     'numDistinctUsers': 60, 'lastReportedAt': None, 'reports': []}}
PUBLIC = {'data': {'ipAddress': '203.0.113.7', 'isWhitelisted': None, 'abuseConfidenceScore': 87, 'countryCode': 'NL',
                   'usageType': 'Data Center/Web Hosting/Transit', 'isp': 'Example Hosting', 'hostnames': ['a.example'],
                   'isTor': True, 'totalReports': 12, 'lastReportedAt': '2026-12-12T10:00:00+00:00',
                   'reports': [{'categories': [18, 22]}, {'categories': [22, 99]}, None]}}


def _reply(query, payload):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.abuseipdb.command')
        harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, payload, None
        result = command.process('@abuseipdb', 'soc', 'alice', [query], [], None)
        return '\n'.join(m['text'] for m in result['messages'])


class NullFieldTests(unittest.TestCase):
    def test_an_address_without_a_country_gets_its_record(self):
        text = _reply('10.0.0.1', RESERVED)
        self.assertIn('**AbuseIPDB lookup for 10.0.0.1**', text)
        row = text.split('\n')[4]
        self.assertEqual(row, '| `10.0.0.1` | - | `Reserved` | `-` | - | `0` | :waving_black_flag: | - | `-` | `244` | - |')
        self.assertNotIn('None', text)
        self.assertNotIn('failed', text)

    def test_fields_that_are_null_where_a_list_is_expected(self):
        answer = {'data': dict(RESERVED['data'], hostnames=None, reports=None)}
        self.assertNotIn('failed', _reply('10.0.0.1', answer))

    def test_a_public_address_reads_as_before(self):
        text = _reply('203.0.113.7', PUBLIC)
        self.assertIn(':flag-nl:', text)
        self.assertIn('`a.example`', text)
        self.assertIn(':onion:', text)
        for category in ('Brute-force', 'SSH abuse', '99'):      # 99: a category the module does not know yet
            self.assertIn(category, text)


if __name__ == '__main__':
    unittest.main()
