"""The dnsdumpster module on the DNSDumpster API.

The answers here are built from the example answer on
https://dnsdumpster.com/developer/, with values reserved for documentation.
None of them was recorded from the API.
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

URL = 'https://api.dnsdumpster.com/domain/'
IP_ONE = {'asn': '64496', 'asn_name': 'EXAMPLE-NET Example Hosting', 'asn_range': '192.0.2.0/24',
          'banners': {'http': {'apps': ['Nginx'], 'server': 'nginx', 'title': '403 Forbidden'}},
          'country': 'Netherlands', 'country_code': 'NL', 'ip': '192.0.2.10', 'ptr': 'host-10.example.net'}
IP_TWO = {'asn': '64497', 'asn_name': 'OTHER-NET', 'asn_range': '2001:db8::/32', 'country': 'Germany', 'country_code': 'DE',
          'ip': '2001:db8::10', 'ptr': ''}
ANSWER = {
    'a': [{'host': 'www.example.com', 'ips': [IP_ONE, IP_TWO]}],
    'cname': [],
    'mx': [{'host': 'mail.example.com', 'ips': [IP_ONE]}],
    'ns': [{'host': 'ns1.example.net', 'ips': [IP_TWO]}, {'host': 'ns2.example.net'}],
    'total_a_recs': 1, 'txt': ['v=spf1 -all'],
}


def _run(params, status=200, body=None, key='dd-key-123', settings=None):
    """Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.dnsdumpster.command')
        command.settings.APIURL['dnsdumpster']['key'] = key
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url=None, headers=None, **kwargs):
            asked.append({'url': url, 'headers': headers or {}, 'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, ANSWER if body is None else body)

        command.requests.get = get
        result = command.process('@dnsdumpster', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


class LookupTests(unittest.TestCase):
    def test_a_row_per_address(self):
        result, _, asked = _run(['example.com'])
        self.assertEqual([(a['url'], a['headers']['X-API-Key'], a['redirects']) for a in asked], [(URL + 'example.com', 'dd-key-123', False)])
        first, a, mx, ns, empty = result['responses']
        self.assertEqual(first, {'preamble': 'DNSDumpster records for `example.com`, a row per address:'})
        self.assertEqual((a['paragraph'], a['render']), ('A records (2)', 'table'))
        self.assertNotIn('raw_markdown', a)
        self.assertEqual(_fields(a, 0), [
            ('Host', 'www.example.com', 'domain-name'), ('IP Address', '192.0.2.10', 'ipv4-addr'),
            ('PTR', 'host-10.example.net', 'domain-name'), ('ASN', 'AS64496', None), ('AS Name', 'EXAMPLE-NET Example Hosting', None),
            ('Range', '192.0.2.0/24', None), ('Country', ':flag-nl: `Netherlands`', 'x-mb:markdown')])
        self.assertEqual(_fields(a, 1)[:3], [('Host', 'www.example.com', 'domain-name'), ('IP Address', '2001:db8::10', 'ipv6-addr'),
                                             ('PTR', '-', None)])
        self.assertEqual(mx['paragraph'], 'MX records (1)')
        self.assertEqual([_fields(ns, row)[:2] for row in range(2)], [
            [('Host', 'ns1.example.net', 'domain-name'), ('IP Address', '2001:db8::10', 'ipv6-addr')],
            [('Host', 'ns2.example.net', 'domain-name'), ('IP Address', '-', None)]])
        self.assertEqual(empty, {'preamble': 'No CNAME records.'})
        self.assertTrue(result['uploads'][0]['filename'].startswith('dnsdumpster-example.com-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), ANSWER)

    def test_record_types_and_input(self):
        result, _, _ = _run(['hxxps://Example[.]com/x', 'MX,', 'a'])
        self.assertEqual([section.get('paragraph') for section in result['responses']], [None, 'A records (2)', 'MX records (1)'])
        _, text, asked = _run(['example.com', 'cname'])
        self.assertEqual(text, 'DNSDumpster has no CNAME records for `example.com`.')
        self.assertEqual(len(asked), 1)

    def test_values_that_are_not_what_they_say(self):
        answer = {'a': [{'host': 'www.example.com', 'ips': [{'ip': 'not-an-ip', 'asn': 'unknown', 'country_code': 'Netherlands',
                                                          'country': 'NL'}, 'x']}, 'y'], 'total_a_recs': '1'}
        result, _, _ = _run(['example.com', 'a'], body=answer)
        section = result['responses'][1]
        self.assertEqual((section['paragraph'], section.get('raw_markdown')), ('A records (1)', None))
        self.assertEqual(_fields(section)[1:4] + _fields(section)[6:], [
            ('IP Address', 'not-an-ip', None), ('PTR', '-', None), ('ASN', 'unknown', None), ('Country', 'NL', None)])

    def test_the_limit(self):
        answer = {'a': [{'host': 'h%d.example.com' % n, 'ips': [{'ip': '192.0.2.%d' % n}]} for n in range(30)], 'total_a_recs': 30}
        section = _run(['example.com', 'a'], body=answer)[0]['responses'][1]
        self.assertEqual((section['paragraph'], len(section['records']), section['raw_markdown']),
                         ('A records (25 of 30)', 25, '_The JSON file has the rest._'))
        section = _run(['example.com', 'a'], body=answer, settings={'MAX_ROWS': 40})[0]['responses'][1]
        self.assertEqual((len(section['records']), section.get('raw_markdown')), (30, None))

    def test_a_total_beyond_the_answer(self):
        answer = dict(ANSWER, total_a_recs=120)
        section = _run(['example.com', 'a'], body=answer)[0]['responses'][1]
        self.assertEqual(section['raw_markdown'], '_DNSDumpster knows 120 A records in all; this answer has 1._')

    def test_nothing_known(self):
        _, text, _ = _run(['example.com'], body={'a': [], 'mx': [], 'ns': [], 'cname': [], 'total_a_recs': 0})
        self.assertEqual(text, 'DNSDumpster has no A, CNAME, MX, NS records for `example.com`.')


class InputTests(unittest.TestCase):
    def test_usage_bad_input_and_no_key(self):
        usage = 'DNSDumpster: give a domain, and optionally record types (`a`, `cname`, `mx`, `ns`), as `@dnsdumpster example.com a, mx`.'
        for params, key, expected in (
                ([], 'k', usage),
                (['not_a`domain'], 'k', 'DNSDumpster: `not_a domain` is not a domain.'),
                (['example.com', 'txt'], 'k', 'DNSDumpster: no such record type `txt`; choose from `a`, `cname`, `mx`, `ns`.'),
                (['example.com/../x'], 'k', None),
                (['example.com'], '<your-api-key-here>', 'DNSDumpster is not configured. Set `key` in `settings.py` (https://dnsdumpster.com/).')):
            with self.subTest(params=params):
                _, text, asked = _run(params, key=key)
                if expected is None:
                    self.assertEqual(asked[0]['url'], URL + 'example.com')
                else:
                    self.assertEqual((text, asked), (expected, []))


class FailureTests(unittest.TestCase):
    def test_what_dnsdumpster_says_is_wrong(self):
        for status, body, expected in (
                (400, {'error': 'Invalid `domain`.'}, 'DNSDumpster does not take `example.com` as a domain: `Invalid  domain`.'),
                (401, {}, 'DNSDumpster refused the key. Check `key` in `settings.py`.'),
                (429, {'error': 'Rate limit exceeded'}, 'DNSDumpster says the rate limit is reached: `Rate limit exceeded`.'),
                (500, ValueError('not json'), 'DNSDumpster answered with HTTP 500.'),
                (200, ValueError('not json'), 'DNSDumpster answered with something that is not a JSON object.'),
                (200, ['x'], 'DNSDumpster answered with something that is not a JSON object.')):
            with self.subTest(status=status, body=body):
                result, text, _ = _run(['example.com'], status=status, body=body)
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)

    def test_a_failed_request_gets_a_reply(self):
        _, text, _ = _run(['example.com'], body=ConnectionError('dd-key-123 refused'))
        self.assertEqual(text, 'The DNSDumpster lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
