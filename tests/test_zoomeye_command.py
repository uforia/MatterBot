"""The zoomeye module on the ZoomEye v2 search API.

The answers here are built from the search API as Knownsec documents it
(github.com/knownsec/ZoomEye-python, api.md: the request, the answer and its
field list), with values reserved for documentation. None of them was recorded
from the API.
"""

import base64
import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

URL = 'https://api.zoomeye.ai/v2/search'
FIELDS = 'ip,port,domain,service,product,version,country.name,banner,update_time'
RECORD = {'ip': '192.0.2.10', 'port': 22, 'domain': '', 'service': 'ssh', 'product': 'OpenSSH', 'version': '8.2p1',
          'country.name': 'Netherlands', 'banner': 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3\r\n', 'update_time': '2026-11-03T14:34:10'}
WEB = {'ip': '192.0.2.11', 'port': 443, 'domain': 'www.example.com', 'service': 'https', 'country.name': 'Germany',
       'banner': 'HTTP/1.1 302 Found Location: https://www.example.com/', 'update_time': '2026-11-04T08:00:00', 'title': ['Example']}
ANSWER = {'code': 60000, 'message': 'success', 'total': 2, 'query': 'ip="192.0.2.10"', 'data': [RECORD, WEB]}


def _run(params, status=200, body=None, key='zm-key-123', settings=None):
    """Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.zoomeye.command')
        command.settings.APIURL['zoomeye']['key'] = key
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def post(url=None, data=None, headers=None, **kwargs):
            asked.append({'url': url, 'body': json.loads(data), 'headers': headers or {}, 'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, ANSWER if body is None else body)

        command.requests.post = post
        result = command.process('@zoomeye', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _query(asked):
    return base64.b64decode(asked['body']['qbase64']).decode('utf-8')


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


class SearchTests(unittest.TestCase):
    def test_an_address_asks_for_the_fields_the_table_shows(self):
        result, _, asked = _run(['192.0.2.10'])
        self.assertEqual(len(asked), 1)
        self.assertEqual((asked[0]['url'], asked[0]['headers']['API-KEY'], asked[0]['redirects']), (URL, 'zm-key-123', False))
        self.assertEqual(asked[0]['body'], {'qbase64': base64.b64encode(b'ip="192.0.2.10"').decode(), 'page': 1, 'pagesize': 10,
                                            'fields': FIELDS})
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']), ('Zoomeye search for `ip="192.0.2.10"`: 2 result(s):', 'table'))
        self.assertEqual(_fields(section, 0), [
            ('IP Address', '192.0.2.10', 'ipv4-addr'), ('Port', '22', None), ('Service', 'ssh', None), ('Product', 'OpenSSH 8.2p1', None),
            ('Domain', '-', None), ('Country', 'Netherlands', None), ('Banner', 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3', None),
            ('Updated', '2026-11-03T14:34:10', None)])
        self.assertEqual(_fields(section, 1)[3:5], [('Product', '-', None), ('Domain', 'www.example.com', 'domain-name')])
        self.assertNotIn('raw_markdown', section)
        self.assertTrue(result['uploads'][0]['filename'].startswith('zoomeye-search-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), ANSWER)

    def test_how_input_becomes_a_query(self):
        for params, query, sub_type in ((['hxxps://Example[.]com/a'], 'domain="example.com"', None),
                                        (['2001:DB8::1'], 'ip="2001:db8::1"', 'v6'),
                                        (['192[.]0.2.10'], 'ip="192.0.2.10"', None),
                                        (['port="22"', '&&', 'country="NL"'], 'port="22" && country="NL"', None)):
            with self.subTest(params=params):
                _, _, asked = _run(params)
                self.assertEqual((_query(asked[0]), asked[0]['body'].get('sub_type')), (query, sub_type))

    def test_more_results_than_rows(self):
        data = [dict(RECORD, port=port) for port in range(1, 13)]
        result, _, asked = _run(['192.0.2.10'], body={'code': 60000, 'total': '163', 'data': data})
        self.assertEqual(asked[0]['body']['pagesize'], 10)
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Zoomeye search for `ip="192.0.2.10"`: 163 result(s), the first 8:')
        self.assertEqual((len(section['records']), section['raw_markdown']), (8, '_The JSON file has the 12 results of the page read._'))
        result, _, asked = _run(['192.0.2.10'], body={'code': 60000, 'total': 12, 'data': data}, settings={'MAX_RECORDS': 20})
        self.assertEqual((asked[0]['body']['pagesize'], len(result['responses'][0]['records'])), (20, 12))

    def test_a_total_that_is_no_number_counts_the_rows(self):
        result, _, _ = _run(['192.0.2.10'], body={'code': 60000, 'total': 'many', 'data': [RECORD, 'x']})
        self.assertEqual(result['responses'][0]['preamble'], 'Zoomeye search for `ip="192.0.2.10"`: 1 result(s):')

    def test_an_ipv6_address_with_a_zone_is_refused(self):
        for value in ('fe80::1%`@all`', 'hxxps://fe80::1%eth0/a'):
            with self.subTest(value=value):
                _, text, asked = _run([value])
                self.assertEqual((text, asked), ('Zoomeye: an IPv6 address with a zone (`%`) is no indicator.', []))

    def test_a_query_with_a_percent_sign_is_still_sent(self):
        _, _, asked = _run(['title="100%"'])
        self.assertEqual(_query(asked[0]), 'title="100%"')

    def test_nothing_found(self):
        for body in ({'code': 60000, 'total': 0, 'data': []}, {'code': 60000}, {'code': 0, 'data': 'x'}):
            with self.subTest(body=body):
                result, text, _ = _run(['192.0.2.10'], body=body)
                self.assertEqual(text, 'Zoomeye search for `ip="192.0.2.10"`: nothing found.')
                self.assertNotIn('uploads', result)

    def test_a_backtick_in_a_query_does_not_end_the_code_span(self):
        result, _, asked = _run(['title="a`b"'])
        self.assertEqual(_query(asked[0]), 'title="a`b"')
        self.assertTrue(result['responses'][0]['preamble'].startswith("Zoomeye search for `title=\"a'b\"`:"))


class InputTests(unittest.TestCase):
    def test_usage_bad_input_and_no_key(self):
        for params, key, expected in (
                ([], 'k', 'Usage: `@zoomeye <IP|domain|query>`.'),
                (['  '], 'k', 'Zoomeye: give an IP address, a domain or a ZoomEye query.'),
                (['a\x00b'], 'k', 'Zoomeye: the query has control characters or is longer than 512 characters.'),
                (['x' * 513], 'k', 'Zoomeye: the query has control characters or is longer than 512 characters.'),
                (['192.0.2.10'], '<your-zoomeye-api-key-here>',
                 'Zoomeye is not configured. Set `key` in `settings.py` (https://www.zoomeye.ai/).')):
            with self.subTest(params=params):
                _, text, asked = _run(params, key=key)
                self.assertEqual((text, asked), (expected, []))


class FailureTests(unittest.TestCase):
    def test_what_zoomeye_says_is_wrong(self):
        for status, body, expected in (
                (401, {'code': 30001, 'message': 'API key is invalid.'},
                 'Zoomeye refused the key: `API key is invalid`. Check `key` in `settings.py`.'),
                (403, {'message': 'Your `plan` does not allow this'}, 'Zoomeye does not allow this search with this account: `Your  plan  does not allow this`.'),
                (429, {}, 'Zoomeye says the request limit of this account is reached.'),
                (500, ValueError('not json'), 'Zoomeye answered the search with HTTP 500.'),
                (200, ValueError('not json'), 'Zoomeye answered the search with something that is not a JSON object.'),
                (200, ['x'], 'Zoomeye answered the search with something that is not a JSON object.'),
                (200, {'code': 30001, 'message': 'API key is invalid'}, 'Zoomeye refused the search (code 30001): `API key is invalid`.'),
                (200, {'code': '30001'}, 'Zoomeye refused the search (code).')):
            with self.subTest(status=status, body=body):
                result, text, _ = _run(['192.0.2.10'], status=status, body=body)
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)

    def test_a_failed_request_is_not_shown(self):
        _, text, _ = _run(['192.0.2.10'], body=ConnectionError('zm-key-123 refused'))
        self.assertEqual(text, 'The Zoomeye lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
