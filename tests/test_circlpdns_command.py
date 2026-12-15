"""circlpdns shows CIRCL Passive DNS records, newest first, as a table."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# As CIRCL sends them: the value in rrname, the name it belongs to in rdata.
OLD = {'rrname': '192.0.2.10', 'rrtype': 'A', 'rdata': 'www.example.com', 'time_first': 1700000000, 'time_last': 1700086400}
NEW = {'rrname': ['a.iana-servers.net', 'b.iana-servers.net'], 'rrtype': 'NS', 'rdata': 'example.com',
       'time_first': 1700000000, 'time_last': 1760000000}


class _Answer(harness._Response):
    """CIRCL answers with a JSON object per line (ndjson), not one JSON document."""

    def __init__(self, lines, status=200):
        super().__init__(status, None)
        self._lines = lines

    @property
    def text(self):
        return '\n'.join(line if isinstance(line, str) else json.dumps(line) for line in self._lines)


def _run(value, lines=(OLD, NEW), status=200, settings=None):
    """process() with CIRCL answering `lines`: (its rendered text, the URLs asked)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.circlpdns.command')
        harness._set_keys(command.settings)
        command.settings.APIURL['circlpdns']['user'] = 'u'
        for name, setting in (settings or {}).items():
            setattr(command.settings, name, setting)
        asked = []

        def get(url, **kwargs):
            asked.append(url)
            return _Answer(list(lines), status)

        command.requests.get = get
        result = command.process('@circlpdns', 'soc', 'alice', [value], [], None)
        return '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


class RecordsTests(unittest.TestCase):
    def test_the_table_newest_first(self):
        text, asked = _run('example.com')
        self.assertEqual(asked, ['https://www.circl.lu/pdns/query/example.com'])
        self.assertTrue(text.startswith('**CIRCL Passive DNS**\n\nCIRCL Passive DNS for `example.com` (domain), 2 of 2 records, newest first:'))
        rows = [line for line in text.split('\n') if line.startswith('| ')]
        self.assertEqual(rows, [
            '| First Seen | Last Seen | Type | Name | Data |',
            '| :- | :- | :- | :- | :- |',
            '| `2023-11-14 22:13:20` | `2025-10-09 08:53:20` | `NS` | `example.com` | `a.iana-servers.net, b.iana-servers.net` |',
            '| `2023-11-14 22:13:20` | `2023-11-15 22:13:20` | `A` | `www.example.com` | `192.0.2.10` |',
        ])

    def test_name_and_data_the_way_dns_has_them(self):
        # CIRCL's answers on 2026-12-15, with documentation values: example.com's A record came as
        # rrname 104.20.23.154, rdata example.com, and so did the same record asked for by address.
        # The card showed the address as the Name.
        for value, record, name, data in (
                ('example.com', {'rrtype': 'A', 'rrname': '192.0.2.10', 'rdata': 'example.com'}, 'example.com', '192.0.2.10'),
                ('192.0.2.10', {'rrtype': 'A', 'rrname': '192.0.2.10', 'rdata': 'example.com'}, 'example.com', '192.0.2.10'),
                ('example.com', {'rrtype': 'PTR', 'rrname': 'example.com', 'rdata': '10.2.0.192.in-addr.arpa'},
                 '10.2.0.192.in-addr.arpa', 'example.com'),
                ('example.com', {'rrtype': 'SOA', 'rrname': 'ns.example.net hostmaster.example.net 1 7200 900 1209600 86400',
                                 'rdata': 'example.com'},
                 'example.com', 'ns.example.net hostmaster.example.net 1 7200 900 1209600 86400')):
            with self.subTest(rrtype=record['rrtype'], value=value):
                text, _ = _run(value, lines=(dict(record, time_first=1700000000, time_last=1700086400),))
                self.assertIn(f"| `{record['rrtype']}` | `{name}` | `{data}` |", text)

    def test_records_past_the_limit_are_counted(self):
        text, _ = _run('example.com', settings={'MAX_ROWS': 1})
        self.assertIn('1 of 2 records, newest first:', text)
        self.assertIn('_…truncated; 1 more record(s) not shown._', text)
        self.assertNotIn('www.example.com', text)

    def test_lines_that_are_not_records_are_left_out(self):
        # A line that was a JSON list made the module fail; an empty object became a row of `?`.
        text, _ = _run('example.com', lines=([], {}, 'not json', '', {'rrtype': 'A'}, OLD))
        self.assertIn('1 of 1 record, newest first:', text)
        self.assertNotIn('`?`', text)

    def test_nothing_that_is_a_record_is_no_records(self):
        for lines in ((), ([],), ({},)):
            with self.subTest(lines=lines):
                self.assertEqual(_run('example.com', lines=lines)[0], 'CIRCL Passive DNS: no records for `example.com`.')

    def test_each_kind_of_query(self):
        for value, asked, kind in (('192.0.2.1', '192.0.2.1', 'IP/CIDR'), ('192.0.2.0/24', '192.0.2.0%2F24', 'IP/CIDR'),
                                   ('hxxps://www.example[.]com/a', 'www.example.com', 'domain')):
            with self.subTest(value=value):
                text, urls = _run(value)
                self.assertEqual(urls, [f'https://www.circl.lu/pdns/query/{asked}'])
                self.assertIn(f'({kind})', text)


class RefusedTests(unittest.TestCase):
    def test_what_it_cannot_read_is_not_asked(self):
        # ip_network() takes an IPv6 zone of any text, a backtick too: the reply echoes the query in a code span.
        for value in ('fe80::1%eth0', 'fe80::1%`@all`', 'example.com\n/x', 'not a thing'):
            with self.subTest(value=value):
                self.assertEqual(_run(value), ('', []))

    def test_every_failed_answer_gets_a_reply(self):
        for status, expected in ((401, 'CIRCL Passive DNS: authentication failed — check `user`/`key`.'),
                                 (404, 'CIRCL Passive DNS: no records for `example.com`.'),
                                 (500, 'CIRCL Passive DNS returned HTTP 500.')):
            with self.subTest(status=status):
                self.assertEqual(_run('example.com', status=status)[0], expected)


if __name__ == '__main__':
    unittest.main()
