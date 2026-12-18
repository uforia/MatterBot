"""The fofa module on the FOFA search API.

The answers here are built from the search API as github.com/fofapro/fofa-py
(fofa/client.py) uses and documents it, with values reserved for documentation.
None of them was recorded from the API.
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

URL = 'https://fofa.info/api/v1/search/all'
ROW = ['https://www.example.com', '192.0.2.10', '443', 'https', 'Netherlands', 'Example Hosting B.V.', 'nginx/1.27.0',
       'Example | Home\r\n`x`']
ANSWER = {'error': False, 'mode': 'extended', 'query': 'ip="192.0.2.10"', 'page': 1, 'size': 2,
          'results': [ROW, ['192.0.2.10:22', '192.0.2.10', '22', 'ssh', 'Netherlands', 'Example Hosting B.V.', '', '']]}


def _run(params, status=200, body=None, config=None, settings=None):
    """Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.fofa.command')
        command.settings.APIURL['fofa'].update({'url': URL, 'email': 'soc@example.org', 'key': 'ff-key-123'})
        command.settings.APIURL['fofa'].update(config or {})
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url=None, params=None, headers=None, **kwargs):
            asked.append({'url': url, 'params': params, 'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, ANSWER if body is None else body)

        command.requests.get = get
        result = command.process('@fofa', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


class SearchTests(unittest.TestCase):
    def test_an_address(self):
        result, _, asked = _run(['192.0.2.10'])
        self.assertEqual((asked[0]['url'], asked[0]['redirects']), (URL, False))
        self.assertEqual(asked[0]['params'], {'email': 'soc@example.org', 'key': 'ff-key-123',
                                              'qbase64': base64.b64encode(b'ip="192.0.2.10"').decode(), 'size': 10,
                                              'fields': 'host,ip,port,protocol,country_name,as_organization,server,title'})
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']), ('Fofa search for `ip="192.0.2.10"`: 2 result(s):', 'table'))
        self.assertEqual(_fields(section, 0), [
            ('Host', 'https://www.example.com', 'url'), ('IP Address', '192.0.2.10', 'ipv4-addr'), ('Port', '443', None),
            ('Protocol', 'https', None), ('Country', 'Netherlands', None), ('AS Organization', 'Example Hosting B.V.', None),
            ('Server', 'nginx/1.27.0', None), ('Title', 'Example | Home `x`', None)])
        self.assertEqual(_fields(section, 1)[0], ('Host', '192.0.2.10:22', None))
        self.assertEqual(_fields(section, 1)[6:], [('Server', '-', None), ('Title', '-', None)])
        self.assertTrue(result['uploads'][0]['filename'].startswith('fofa-search-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), ANSWER)

    def test_how_input_becomes_a_query(self):
        for params, query in ((['hxxps://Example[.]com/a'], 'domain="example.com"'), (['2001:DB8::1'], 'ip="2001:db8::1"'),
                              (['port="22"', '&&', 'country="NL"'], 'port="22" && country="NL"')):
            with self.subTest(params=params):
                _, _, asked = _run(params)
                self.assertEqual(base64.b64decode(asked[0]['params']['qbase64']).decode(), query)

    def test_configured_fields_are_the_columns(self):
        answer = {'error': False, 'size': 1, 'results': [['example.com', '192.0.2.10', '64496', 'extra']]}
        result, _, asked = _run(['x'], body=answer, settings={'FOFA_FIELDS': 'domain, ip,as_number,ip,Bad-Name,my_field'})
        self.assertEqual(asked[0]['params']['fields'], 'domain,ip,as_number,my_field')
        self.assertEqual(_fields(result['responses'][0]), [
            ('Domain', 'example.com', 'domain-name'), ('IP Address', '192.0.2.10', 'ipv4-addr'), ('ASN', '64496', None),
            ('my_field', 'extra', None)])
        _, _, asked = _run(['x'], body=answer, settings={'FOFA_FIELDS': 'A-B, '})
        self.assertEqual(asked[0]['params']['fields'], 'host,ip,port,protocol,country_name,as_organization,server,title')

    def test_one_field_returns_each_result_as_a_value_and_short_rows_are_padded(self):
        result, _, _ = _run(['x'], body={'error': False, 'size': 3, 'results': ['192.0.2.10', ['192.0.2.11'], True]},
                            settings={'FOFA_FIELDS': 'ip,port'})
        section = result['responses'][0]
        self.assertEqual([_fields(section, row) for row in range(2)], [
            [('IP Address', '192.0.2.10', 'ipv4-addr'), ('Port', '-', None)],
            [('IP Address', '192.0.2.11', 'ipv4-addr'), ('Port', '-', None)]])
        self.assertEqual(section['preamble'], 'Fofa search for `x`: 3 result(s), the first 2:')

    def test_more_results_than_rows(self):
        rows = [['192.0.2.%d:80' % n, '192.0.2.%d' % n] for n in range(12)]
        result, _, _ = _run(['x'], body={'error': False, 'size': 1234, 'results': rows}, settings={'FOFA_FIELDS': 'host,ip'})
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Fofa search for `x`: 1234 result(s), the first 8:')
        self.assertEqual((len(section['records']), section['raw_markdown']), (8, '_The JSON file has the 12 results of the page read._'))

    def test_long_values_are_cut(self):
        answer = {'error': False, 'size': 1, 'results': [['h' * 70, '192.0.2.10', '80', 'http', 'NL', 'AS', 's' * 50, 't' * 60]]}
        values = {name: value for name, value, _ in _fields(_run(['x'], body=answer)[0]['responses'][0])}
        self.assertEqual((values['Host'], values['Server'], values['Title']), ('h' * 60 + '…', 's' * 40 + '…', 't' * 50 + '…'))

    def test_an_ipv6_address_with_a_zone_is_refused(self):
        for value in ('fe80::1%`@all`', 'hxxps://fe80::1%eth0/a'):
            with self.subTest(value=value):
                _, text, asked = _run([value])
                self.assertEqual((text, asked), ('Fofa: an IPv6 address with a zone (`%`) is no indicator.', []))

    def test_a_query_with_a_percent_sign_is_still_sent(self):
        _, _, asked = _run(['title="100%"'])
        self.assertEqual(base64.b64decode(asked[0]['params']['qbase64']).decode(), 'title="100%"')

    def test_nothing_found(self):
        for body in ({'error': False, 'size': 0, 'results': []}, {'error': False}, {'error': False, 'results': 'x'}):
            with self.subTest(body=body):
                result, text, _ = _run(['192.0.2.10'], body=body)
                self.assertEqual(text, 'Fofa search for `ip="192.0.2.10"`: nothing found.')
                self.assertNotIn('uploads', result)

    def test_a_backtick_in_a_query_does_not_end_the_code_span(self):
        result, _, _ = _run(['title="a`b"'])
        self.assertTrue(result['responses'][0]['preamble'].startswith("Fofa search for `title=\"a'b\"`:"))


class InputTests(unittest.TestCase):
    def test_usage_bad_input_and_no_account(self):
        for params, config, expected in (
                ([], {}, 'Usage: `@fofa <IP|domain|query>`.'),
                (['  '], {}, 'Fofa: give an IP address, a domain or a FOFA query.'),
                (['a\x00b'], {}, 'Fofa: the query has control characters or is longer than 512 characters.'),
                (['192.0.2.10'], {'email': '<your-fofa-account-email-here>'},
                 'Fofa is not configured. Set `email` and `key` in `settings.py` (free tier at https://en.fofa.info/).'),
                (['192.0.2.10'], {'key': ''},
                 'Fofa is not configured. Set `email` and `key` in `settings.py` (free tier at https://en.fofa.info/).')):
            with self.subTest(params=params, config=config):
                _, text, asked = _run(params, config=config)
                self.assertEqual((text, asked), (expected, []))


class FailureTests(unittest.TestCase):
    def test_what_fofa_says_is_wrong(self):
        for status, body, expected in (
                (200, {'error': True, 'errmsg': '[820001] API key is `invalid`.'}, 'Fofa refused the search: `[820001] API key is  invalid`.'),
                (200, {'error': True}, 'Fofa refused the search.'),
                (401, {}, 'Fofa refused the account. Check `email` and `key` in `settings.py`.'),
                (429, {}, 'Fofa says the request limit of this account is reached.'),
                (502, {}, 'Fofa answered the search with HTTP 502.'),
                (200, ValueError('not json'), 'Fofa answered the search with something that is not JSON.'),
                (200, ['x'], 'Fofa answered the search with something that is not a JSON object.')):
            with self.subTest(status=status, body=body):
                result, text, _ = _run(['192.0.2.10'], status=status, body=body)
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)

    def test_a_failed_request_does_not_show_the_key(self):
        _, text, _ = _run(['192.0.2.10'], body=ConnectionError('https://fofa.info/?email=soc@example.org&key=ff-key-123'))
        self.assertEqual(text, 'The Fofa lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
