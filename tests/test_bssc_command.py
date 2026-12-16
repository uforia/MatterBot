"""bssc asks for its token as documented, shows Symantec's insight as a card, and replies to every failure."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
HOST = 'https://api.sep.securitycloud.symantec.com'
TOKEN = (200, {'access_token': 't0k', 'token_type': 'Bearer', 'expires_in': 3600})
INSIGHT = {'network': 'example.com', 'reputation': 'BAD', 'reputationConfidence': 90, 'threatRiskLevel': {'level': 9},
           'categorization': {'categories': [{'id': 43, 'name': 'Malicious Sources/Malnets'}]}, 'firstSeen': '2025-03-01',
           'lastSeen': '2026-12-01', 'prevalence': 'Low', 'prevalenceBand': 'LessThanFifty',
           'targetOrgs': {'topCountries': ['US', 'NL'], 'topIndustries': ['Government']}, 'actors': ['Example Actor'],
           'associatedReferences': [{'url': 'https://example.org/report', 'description': 'A public report'},
                                    {'url': 'javascript:alert(1)', 'description': 'Not a web address'}]}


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


def _run(params, token=TOKEN, insight=(200, INSIGHT), key='test-key', url=None):
    """process() with the token and the insight answered as given: (result, rendered text, the requests sent)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.bssc.command')
        command.settings.APIURL['bssc']['key'] = key
        if url:
            command.settings.APIURL['bssc']['url'] = url
        asked = []

        def post(target, **kwargs):
            asked.append(('POST', target, kwargs))
            return _Answer(*token)

        def get(target, **kwargs):
            asked.append(('GET', target, kwargs))
            return _Answer(*insight)

        command.requests.post, command.requests.get = post, get
        result = command.process('@bssc', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked


class LookupTests(unittest.TestCase):
    def test_the_token_then_the_insight(self):
        result, text, asked = _run(['example.com'])
        (method, url, kwargs), (method2, url2, kwargs2) = asked
        # On main the token request had no body; the docs list grant_type=client_credentials as required.
        self.assertEqual((method, url, kwargs['data']), ('POST', HOST + '/v1/oauth2/tokens', {'grant_type': 'client_credentials'}))
        self.assertEqual(kwargs['headers']['Authorization'], 'Basic test-key')
        self.assertEqual((method2, url2), ('GET', HOST + '/v1/threat-intel/insight/network/example.com'))
        self.assertEqual(kwargs2['headers']['Authorization'], 'Bearer t0k')
        self.assertIs(kwargs['allow_redirects'], False)
        self.assertIs(kwargs2['allow_redirects'], False)
        for row in ('| **Reputation** | `BAD (confidence 90)` |', '| **Threat Risk Level** | `9` |',
                    '| **Categories** | `Malicious Sources/Malnets` |', '| **Prevalence Band** | `LessThanFifty` |',
                    '| **Targeted Countries** | :flag-us: `US`, :flag-nl: `NL` |', '| **Threat Actors** | `Example Actor` |',
                    # On main every reference link was broken: `[A report] |(url)`.
                    '| `A public report` | [Open](https://example.org/report) |', '| `Not a web address` | `javascript:alert(1)` |'):
            self.assertIn(row, text)
        self.assertEqual(result['responses'][0]['tone'], 'danger')

    def test_the_regions_host_for_the_token_too(self):
        asked = _run(['example.com'], url='https://api.eu.example.com/v1/threat-intel/insight/')[2]
        self.assertEqual([url for _, url, _ in asked], ['https://api.eu.example.com/v1/oauth2/tokens',
                                                        'https://api.eu.example.com/v1/threat-intel/insight/network/example.com'])

    def test_values_as_the_api_takes_them(self):
        for value, path in (
                # On main an uppercase domain was never asked, and a URL went into the path as it was:
                # the docs say everything from its ? or # is then dropped.
                ('Example.COM', 'network/example.com'),
                ('https://example.com/A?b=1#c', 'network/https%3A%2F%2Fexample.com%2FA%3Fb%3D1%23c'),
                ('192.0.2.1', 'network/192.0.2.1'), (SHA256.upper(), f'file/{SHA256}')):
            with self.subTest(value=value):
                self.assertEqual(_run([value])[2][1][1], f'{HOST}/v1/threat-intel/insight/{path}')

    def test_a_file(self):
        answer = {'file': SHA256, 'reputation': 'GOOD', 'prevalence': 'Millions', 'firstSeen': '2020-01-01',
                  'targetOrgs': {'topCountries': ['NL', 'XYZ']}, 'associatedReferences': []}
        result, text, _ = _run([SHA256], insight=(200, answer))
        self.assertIn('| **Prevalence** | `Millions` |', text)
        # A code that is not two letters: no flags, the codes as data.
        self.assertIn('| **Targeted Countries** | `NL, XYZ` |', text)
        self.assertNotIn('tone', result['responses'][0])
        self.assertEqual(len(result['responses']), 1)

    def test_only_what_the_answer_has(self):
        # On main, an empty list of categories left a broken row.
        text = _run(['example.com'], insight=(200, {'reputation': 'UNKNOWN', 'categorization': {'categories': []}}))[1]
        self.assertNotIn('Categories', text)
        self.assertIn('| **Reputation** | `UNKNOWN` |', text)
        self.assertEqual(_run(['example.com'], insight=(200, {'network': 'example.com'}))[0], {'messages': []})

    def test_private_addresses_are_not_sent(self):
        # The API refuses them (HTTP 400), and @ioc asks every module about every address.
        for value in ('10.1.2.3', '172.16.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1'):
            with self.subTest(value=value):
                self.assertEqual(_run([value])[0:3:2], ({'messages': []}, []))


class FailureTests(unittest.TestCase):
    def test_the_token(self):
        for token, expected in (
                ((401, {'error': 'invalid_client'}), 'Broadcom Symantec Security Cloud refused the credentials (HTTP 401).'),
                ((429, {}), 'Broadcom Symantec Security Cloud: rate-limited (HTTP 429).'),
                ((400, {'error': 'invalid_request'}), 'Broadcom Symantec Security Cloud gave no token (HTTP 400).'),
                ((200, ValueError('x')), 'Broadcom Symantec Security Cloud gave no token (HTTP 200).')):
            with self.subTest(token=token):
                _, text, asked = _run(['example.com'], token=token)
                # On main a failed token gave no reply.
                self.assertEqual((text, len(asked)), (expected, 1))

    def test_the_insight(self):
        for insight, expected in (
                ((401, {}), 'Broadcom Symantec Security Cloud refused the token (HTTP 401).'),
                ((429, {}), 'Broadcom Symantec Security Cloud: rate-limited or out of its daily quota (HTTP 429).'),
                ((400, {'error_message': 'invalid input value'}), 'Broadcom Symantec Security Cloud answered HTTP 400 to the lookup of `example.com`.'),
                ((200, ValueError('x')), 'Broadcom Symantec Security Cloud sent no JSON for `example.com`.')):
            with self.subTest(insight=insight):
                self.assertEqual(_run(['example.com'], insight=insight)[1], expected)
        self.assertEqual(_run(['example.com'], insight=(404, {}))[0], {'messages': []})

    def test_nothing_is_sent_for_what_it_does_not_take(self):
        for params in ([], ['hello'], ['d41d8cd98f00b204e9800998ecf8427e'], ['2001:db8::1']):
            with self.subTest(params=params):
                self.assertEqual(_run(params)[0:3:2], ({'messages': []}, []))


if __name__ == '__main__':
    unittest.main()
