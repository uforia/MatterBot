"""The onyphe module on Onyphe's summary and simple APIs (v2).

The answers here are built in the shapes Onyphe documents
(https://search.onyphe.io/docs/general-apis/summary and .../simple: count,
error, myip, results with @category and @timestamp, status, text, total), the
categories' fields as the Cortex Onyphe analyzer reads them, with values
reserved for documentation. None of them was recorded from the API.

The module needs tldextract (requirements.txt) to tell a domain from a host
name. These tests use the render test's stand-in, whose registered domain is
a name's last two labels; the one test that needs the public-suffix list is
skipped where tldextract is not installed.
"""

import contextlib
import importlib
import importlib.util
import logging
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy, validate_structured  # noqa: E402
from test_command_render import FAKES  # noqa: E402

BASE = 'https://www.onyphe.io/api/v2/'
GEOLOC = {'@category': 'geoloc', '@timestamp': '2026-12-01T00:00:00.000Z', 'seen_date': '2026-12-01',
          'ip': '192.0.2.10', 'country': 'NL', 'city': 'Amsterdam', 'subnet': '192.0.2.0/24'}
THREAT = {'@category': 'threatlist', '@timestamp': '2026-12-02T00:00:00.000Z', 'seen_date': '2026-12-02',
          'ip': '192.0.2.10', 'threatlist': 'example-blocklist', 'subnet': '192.0.2.0/24'}
SCAN = {'@category': 'datascan', '@timestamp': '2026-12-04T00:00:00.000Z', 'ip': '192.0.2.10', 'port': 443,
        'transport': 'tcp', 'protocol': 'http', 'hostname': ['www.example.com', 'mail.example.com'],
        'app': {'http': {'title': 'not a column'}}}


def _answer(results, total=None):
    return {'count': len(results), 'error': 0, 'myip': '198.51.100.7', 'results': results, 'status': 'ok',
            'text': 'Success', 'took': 0.1, 'total': len(results) if total is None else total}


ANSWER = _answer([GEOLOC, THREAT, SCAN])


def _run(params, status=200, body=None, key='op-key-123', settings=None, logs=None, real_tldextract=False):
    """Returns (the result, its text, requests made); with `logs`, a list, what the module logged goes in it."""
    with harness._isolated(REPO_ROOT) as wire, \
            (contextlib.nullcontext() if real_tldextract else FAKES['tldextract'](wire)):
        command = importlib.import_module('commands.onyphe.command')
        command.settings.APIURL['onyphe']['key'] = key
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url=None, headers=None, **kwargs):
            asked.append({'url': url, 'auth': (headers or {}).get('Authorization'),
                          'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, ANSWER if body is None else body)

        command.requests.get = get
        if logs is None:
            result = command.process('@onyphe', 'soc', 'alice', list(params), [], None)
        else:
            # The harness turns logging off.
            logging.disable(logging.NOTSET)
            with unittest.TestCase().assertLogs('MatterBot', 'ERROR') as caught:
                result = command.process('@onyphe', 'soc', 'alice', list(params), [], None)
            logs.extend(caught.output)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _table(section):
    return [[(field['name'], field['value'], field.get('stixtype')) for field in record['fields']]
            for record in section['records']]


class SummaryTests(unittest.TestCase):
    def test_an_address_gets_a_table_per_category(self):
        result, _, asked = _run(['192.0.2.10'])
        self.assertEqual(asked, [{'url': BASE + 'summary/ip/192.0.2.10', 'auth': 'bearer op-key-123', 'redirects': False}])
        self.assertEqual(validate_structured(result), [])
        self.assertEqual(result['source'], 'Onyphe')
        first, geoloc, threat, scan = result['responses']
        self.assertEqual(first, {'preamble': 'Onyphe summary for IP `192.0.2.10`, last 30 days (3 records):'})
        # The IP column only repeats the address asked about, so it is left out.
        self.assertEqual((geoloc['paragraph'], geoloc['render'], geoloc.get('tone')), ('Geolocation (1)', 'table', None))
        self.assertEqual(_table(geoloc), [[('Seen', '2026-12-01', None), ('Subnet', '192.0.2.0/24', None),
                                           ('Country', 'NL', None), ('City', 'Amsterdam', None)]])
        self.assertEqual((threat['paragraph'], threat['tone']), ('Threat lists (1)', 'danger'))
        self.assertEqual(_table(threat), [[('Seen', '2026-12-02', None), ('Threat list', 'example-blocklist', None),
                                           ('Subnet', '192.0.2.0/24', None)]])
        # No seen_date: the day of @timestamp. Several names in one cell, each defanged; a nested object is no column.
        self.assertEqual(_table(scan), [[('Seen', '2026-12-04', None), ('Port', '443', None), ('Transport', 'tcp', None),
                                         ('Protocol', 'http', None),
                                         ('Host name', 'www[.]example.com, mail[.]example.com', None)]])

    def test_a_domain_and_a_host_name_get_their_own_summary(self):
        for target, path, label in (('example.com', 'summary/domain/example.com', 'domain `example.com`'),
                                    ('www[.]example[.]com', 'summary/hostname/www.example.com', 'host name `www.example.com`'),
                                    ('hxxps://mail.example.com/x', 'summary/hostname/mail.example.com', 'host name `mail.example.com`')):
            with self.subTest(target=target):
                result, _, asked = _run([target])
                self.assertEqual(asked[0]['url'], BASE + path)
                self.assertEqual(result['responses'][0]['preamble'], f'Onyphe summary for {label}, last 30 days (3 records):')

    @unittest.skipUnless(importlib.util.find_spec('tldextract'), 'needs tldextract (requirements.txt)')
    def test_the_public_suffix_list_tells_a_domain_from_a_host_name(self):
        for target, path in (('Example.co.uk.', 'summary/domain/example.co.uk'),
                             ('www.example.co.uk', 'summary/hostname/www.example.co.uk')):
            with self.subTest(target=target):
                _, _, asked = _run([target], real_tldextract=True)
                self.assertEqual(asked[0]['url'], BASE + path)

    def test_for_a_domain_the_ip_column_is_shown(self):
        result, _, _ = _run(['example.com'])
        self.assertEqual(_table(result['responses'][1])[0][1], ('IP', '192.0.2.10', 'ipv4-addr'))

    def test_an_ipv6_address_is_sent_escaped(self):
        _, _, asked = _run(['2001:db8::1'], body=_answer([]))
        self.assertEqual(asked[0]['url'], BASE + 'summary/ip/2001%3Adb8%3A%3A1')

    def test_rows_past_max_records_are_counted_per_category(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer([THREAT] * 3 + [GEOLOC], total=50), settings={'MAX_RECORDS': 2})
        first, threat, geoloc = result['responses']
        self.assertEqual(first['preamble'], 'Onyphe summary for IP `192.0.2.10`, last 30 days (4 of 50 records):')
        self.assertEqual((threat['paragraph'], len(threat['records'])), ('Threat lists (2 of 3)', 2))
        self.assertEqual(geoloc['paragraph'], 'Geolocation (1)')

    def test_a_category_that_is_no_plain_name_is_other(self):
        odd = [dict(GEOLOC, **{'@category': 'evil` **x**'}), dict(GEOLOC, **{'@category': 'newscan'})]
        result, _, _ = _run(['192.0.2.10'], body=_answer(odd))
        self.assertEqual([section['paragraph'] for section in result['responses'][1:]], ['other (1)', 'newscan (1)'])

    def test_more_names_than_a_cell_holds_are_counted(self):
        many = dict(SCAN, hostname=['a.example.com', 'b.example.com', 'c.example.com', 'd.example.com', 'e.example.com'])
        result, _, _ = _run(['192.0.2.10'], body=_answer([many]))
        self.assertEqual(_table(result['responses'][1])[0][4],
                         ('Host name', 'a[.]example.com, b[.]example.com, c[.]example.com (+2)', None))

    def test_one_name_is_typed_and_left_to_the_renderer(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer([dict(SCAN, hostname=['www.example.com'])]))
        self.assertEqual(_table(result['responses'][1])[0][4], ('Host name', 'www.example.com', 'domain-name'))

    def test_at_most_six_columns_besides_the_day(self):
        wide = dict(SCAN, threatlist='x', domain='example.com', subnet='192.0.2.0/24', country='NL', city='Amsterdam')
        result, _, _ = _run(['192.0.2.10'], body=_answer([wide]))
        self.assertEqual([name for name, _, _ in _table(result['responses'][1])[0]],
                         ['Seen', 'Port', 'Transport', 'Protocol', 'Threat list', 'Host name', 'Domain'])

    def test_an_object_is_no_value(self):
        odd = dict(SCAN, product={'name': 'nginx'}, hostname=[{'name': 'x'}, 'www.example.com'])
        result, _, _ = _run(['192.0.2.10'], body=_answer([odd]))
        row = _table(result['responses'][1])[0]
        self.assertNotIn('Product', [name for name, _, _ in row])
        self.assertEqual(row[4], ('Host name', 'www.example.com', 'domain-name'))

    def test_nothing_found(self):
        _, text, _ = _run(['192.0.2.10'], body=_answer([]))
        self.assertEqual(text, 'Onyphe has no summary for IP `192.0.2.10` in the last 30 days.')


class SubcommandTests(unittest.TestCase):
    def test_each_subcommand_asks_its_endpoint(self):
        for params, path in ((['resolver', '192.0.2.10'], 'simple/resolver/192.0.2.10'),
                             (['resolver', 'example.com'], 'simple/resolver/forward/example.com'),
                             (['threatlist', '192.0.2.10'], 'simple/threatlist/192.0.2.10'),
                             (['ctl', 'www.example.com'], 'simple/ctl/www.example.com'),
                             (['datascan', '192.0.2.10'], 'simple/datascan/192.0.2.10'),
                             (['SUMMARY', '192.0.2.10'], 'summary/ip/192.0.2.10')):
            with self.subTest(params=params):
                _, _, asked = _run(params)
                self.assertEqual(asked[0]['url'], BASE + path)

    def test_a_subcommand_says_what_it_takes(self):
        for params, expected in ((['threatlist', 'example.com'], 'Onyphe threatlist takes an IP address.'),
                                 (['ctl', '192.0.2.10'], 'Onyphe ctl takes a domain or a host name.'),
                                 (['datascan', 'not an ip'], 'Onyphe datascan takes an IP address.'),
                                 (['ctl'], 'Usage: `@onyphe ctl <target>`, with a domain or a host name.'),
                                 ([], 'Usage: `@onyphe [summary|resolver|threatlist|ctl|datascan] <target>`; '
                                      'a bare `@onyphe <IP|domain>` asks for the summary.')):
            with self.subTest(params=params):
                _, text, asked = _run(params)
                self.assertEqual((text, asked), (expected, []))

    def test_a_bare_word_that_is_no_target_gets_no_reply(self):
        result, text, asked = _run(['hello'])
        self.assertEqual((result, text, asked), ({'messages': []}, '', []))

    def test_an_ipv6_address_with_a_zone_is_no_target(self):
        for value in ('fe80::1%`x`', 'fe80::1%eth0', 'fe80::1%25eth0'):
            with self.subTest(value=value):
                result, _, asked = _run([value])
                self.assertEqual((result, asked), ({'messages': []}, []))
                _, text, asked = _run(['datascan', value])
                self.assertEqual((text, asked), ('Onyphe datascan takes an IP address.', []))

    def test_the_preamble_names_what_was_asked(self):
        result, _, _ = _run(['threatlist', '192.0.2.10'], body=_answer([THREAT]))
        self.assertEqual(result['responses'][0]['preamble'],
                         'Onyphe threat lists for IP `192.0.2.10`, last 30 days (1 record):')


class RefusalTests(unittest.TestCase):
    def test_onyphes_own_error_is_shown_cleaned(self):
        for status in (200, 400):
            with self.subTest(status=status):
                body = {'count': 0, 'error': 22, 'myip': '198.51.100.7', 'status': 'nok', 'text': 'API `endpoint`|\nnot found'}
                _, text, _ = _run(['192.0.2.10'], status=status, body=body)
                self.assertEqual(text, 'Onyphe refused the lookup: `API  endpoint  not found` (error 22).')

    def test_a_status_without_an_error(self):
        for status, expected in ((401, 'Onyphe: authentication failed — check the API token.'),
                                 (429, 'Onyphe: rate-limited (HTTP 429). Free-tier quota may be exhausted.'),
                                 (500, 'Onyphe returned HTTP 500.')):
            with self.subTest(status=status):
                _, text, _ = _run(['192.0.2.10'], status=status, body='<html>')
                self.assertEqual(text, expected)

    def test_an_answer_that_is_no_json_object(self):
        for body in ('<html>', ['list']):
            with self.subTest(body=body):
                _, text, _ = _run(['192.0.2.10'], body=body)
                self.assertEqual(text, 'Onyphe: unrecognised response shape.')

    def test_a_failed_request_is_logged_and_said(self):
        logs = []
        _, text, _ = _run(['192.0.2.10'], body=harness._RequestException('boom'), logs=logs)
        self.assertEqual(text, 'The Onyphe lookup failed; see the bot log for details.')
        self.assertTrue(logs and logs[0].startswith('ERROR:MatterBot:onyphe request failed'))

    def test_no_request_without_a_key(self):
        for key in ('<your-onyphe-api-token-here>', '', None):
            with self.subTest(key=key):
                _, text, asked = _run(['192.0.2.10'], key=key)
                self.assertEqual((text, asked), (
                    'Onyphe is not configured. Set `key` in `settings.py` (free tier at https://www.onyphe.io/).', []))


if __name__ == '__main__':
    unittest.main()
