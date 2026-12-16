"""phishstats shows the reports for a domain as a table, its URLs and addresses defanged."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# The fields of a PhishStats report the module reads, in the shape of its answer of 2026-12-16;
# the URL and the address are documentation values.
REPORT = {'date': '2026-12-08T22:01:15.000Z', 'url': 'https://login.example.com/verify', 'score': 4.6, 'countrycode': 'FR',
          'countryname': 'France', 'ip': '192.0.2.10', 'title': 'Strona w budowie'}


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return json.loads(json.dumps(self._payload))


def _run(params, status=200, payload=None, raises=None):
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.phishstats.command')
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs))
            if raises:
                raise raises(command)
            return _Answer(status, [REPORT] if payload is None else payload)

        command.requests.get = get
        result = command.process('@phishstats', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(message['text'] for message in to_legacy(result)['messages']), asked


class SearchTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        result, text, asked = _run(['example.com'])
        (url, kwargs), = asked
        self.assertEqual(url, 'https://api.phishstats.info/api/phishing')
        self.assertEqual(kwargs['params'], {'_where': '(host,like,~example.com~)', '_sort': '-date', '_size': 20})
        self.assertFalse(kwargs['allow_redirects'])
        self.assertIn('PhishStats reports for host names containing `example.com`, newest first:', text)
        self.assertIn('| `2026-12-08T22:01:15.000Z` | `hxxps://login[.]example.com/verify` | `4.6` | :flag-fr: `France` | '
                      '`192[.]0.2.10` | `Strona w budowie` |', text)
        self.assertEqual(result['responses'][0]['tone'], 'warning')

    def test_a_defanged_domain_or_a_url(self):
        # On main `example[.]com` was refused.
        for value in ('example[.]com', 'EXAMPLE.com.', 'hxxps://example[.]com/login?a=1', 'https://Example.com:8443/x'):
            with self.subTest(value=value):
                self.assertEqual(_run([value])[2][0][1]['params']['_where'], '(host,like,~example.com~)')

    def test_api_text_stays_data(self):
        report = dict(REPORT, url='javascript:alert(1)', ip='not an address', countrycode=None, countryname=None,
                      title='x' * 300, score=None)
        fields = _run(['example.com'], payload=[report, 'not a report'])[0]['responses'][0]['records']
        self.assertEqual(len(fields), 1)
        values = {field['name']: field for field in fields[0]['fields']}
        self.assertEqual(values['URL']['stixtype'], 'url')
        self.assertEqual(values['IP'], {'name': 'IP', 'value': 'not an address'})
        self.assertEqual(values['Country']['value'], '-')
        self.assertEqual(values['Score']['value'], '-')
        self.assertEqual(values['Title']['value'], 'x' * 160 + '…')
        self.assertEqual(_run(['example.com'], payload=[dict(REPORT, ip='2001:db8::1')])[0]['responses'][0]['records'][0]['fields'][4],
                         {'name': 'IP', 'value': '2001:db8::1', 'stixtype': 'ipv6-addr'})

    def test_a_full_page(self):
        text = _run(['example.com'], payload=[REPORT] * 20)[1]
        self.assertIn('_The newest 20 are shown; PhishStats may have more._', text)
        self.assertNotIn('may have more', _run(['example.com'], payload=[REPORT] * 19)[1])


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for status, payload, expected in (
                (200, [], 'PhishStats has no phishing report for a host name containing `example.com`.'),
                (301, {}, 'PhishStats returned HTTP 301 for `example.com`.'),
                (200, {'error': 'x'}, 'PhishStats sent no list of reports for `example.com`.'),
                (200, ValueError('x'), 'PhishStats sent no list of reports for `example.com`.')):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run(['example.com'], status, payload)[1], expected)
        self.assertEqual(_run(['example.com'], raises=lambda command: command.requests.exceptions.Timeout())[1],
                         'PhishStats did not answer within 30 seconds. Try again later.')
        self.assertEqual(_run(['example.com'], raises=lambda command: RuntimeError('x'))[1],
                         'The PhishStats lookup failed; see the bot log for details.')

    def test_what_is_not_a_domain(self):
        # On main the value was echoed as typed: a backtick in it ended the code span.
        for value, shown in (('a`b @here', 'ab @here'), ('192.0.2.1', '192.0.2.1'), ('not a domain', 'not a domain'),
                             # A URL whose host name could not go into PhishStats' filter expression.
                             ('https://a_b.example.com/x', 'https://a_b.example.com/x'),
                             ('http://[2001:db8::1]/x', 'http://[2001:db8::1]/x')):
            with self.subTest(value=value):
                _, text, asked = _run([value])
                self.assertEqual(asked, [])
                self.assertEqual(text, f'PhishStats: `{shown}` is not a domain or a URL. Give a host name such as `example.com`.')
        self.assertTrue(_run([])[1].startswith('Usage: `@phishstats <domain>`'))


if __name__ == '__main__':
    unittest.main()
