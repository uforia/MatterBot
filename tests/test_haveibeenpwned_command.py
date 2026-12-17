"""The haveibeenpwned module on the HIBP API v3.

The answers here are built from the examples and the breach model on
https://haveibeenpwned.com/API/v3, with values reserved for documentation
where they name a person. None of them was recorded from the API.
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

API = 'https://haveibeenpwned.com/api/v3/'
ADOBE = {'Name': 'Adobe', 'Title': 'Adobe', 'Domain': 'adobe.com', 'BreachDate': '2013-10-04', 'AddedDate': '2013-12-04T00:00:00Z',
         'ModifiedDate': '2022-05-15T23:52:49Z', 'PwnCount': 152445165,
         'Description': 'In October 2013, 153 million Adobe accounts were breached with each containing an internal ID, username, '
                        'email, <em>encrypted</em> password and a password hint in plain text. The unencrypted hints also '
                        '<a href="http://www.example.com/adobe" target="_blank" rel="noopener">disclosed much</a> &amp; more.',
         'LogoPath': 'https://logos.haveibeenpwned.com/Adobe.png',
         'DataClasses': ['Email addresses', 'Password hints', 'Passwords', 'Usernames'],
         'IsVerified': True, 'IsFabricated': False, 'IsSensitive': False, 'IsRetired': False, 'IsSpamList': False,
         'IsMalware': False, 'IsStealerLog': False, 'IsSubscriptionFree': False}
STEALER = {'Name': 'ExampleStealer', 'Title': 'Example Stealer Logs', 'Domain': '', 'BreachDate': '2025-01-12', 'PwnCount': 1200,
           'DataClasses': ['Email addresses', 'Passwords', 'URLs', 'Usernames', 'Browser user agent details'],
           'IsVerified': False, 'IsStealerLog': True, 'IsMalware': True}


def _run(params, status=200, body=None, key='hibp-key-123', settings=None):
    """Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.haveibeenpwned.command')
        command.settings.APIURL['hibp']['key'] = key
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url=None, headers=None, **kwargs):
            asked.append({'url': url, 'headers': headers or {}, 'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, body)

        command.requests.get = get
        result = command.process('@hibp', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


class BreachTests(unittest.TestCase):
    def test_a_breach_needs_no_key(self):
        result, _, asked = _run(['breach', 'Adobe'], body=ADOBE)
        self.assertEqual((asked[0]['url'], asked[0]['redirects']), (API + 'breach/Adobe', False))
        self.assertNotIn('hibp-api-key', asked[0]['headers'])
        self.assertEqual(asked[0]['headers']['Accept'], 'application/json')
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']), ('HIBP breach `Adobe`:', 'kv'))
        self.assertNotIn('tone', section)
        self.assertEqual(_fields(section), [
            ('Title', 'Adobe', None), ('Name', 'Adobe', None), ('Domain', 'adobe.com', 'domain-name'),
            ('Breach Date', '2013-10-04', None), ('Added', '2013-12-04T00:00:00Z', None), ('Modified', '2022-05-15T23:52:49Z', None),
            ('Accounts', '152,445,165', None), ('Data Classes', 'Email addresses, Password hints, Passwords, Usernames', None),
            ('Description', 'In October 2013, 153 million Adobe accounts were breached with each containing an internal ID, '
                            'username, email, encrypted password and a password hint in plain text. The unencrypted hints also '
                            'disclosed much & more.', None),
            ('Logo', '[Adobe.png](https://logos.haveibeenpwned.com/Adobe.png)', 'x-mb:markdown')])
        self.assertTrue(result['uploads'][0]['filename'].startswith('hibp-breach-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), ADOBE)

    def test_flags_and_a_logo_elsewhere(self):
        answer = dict(STEALER, LogoPath='https://example.com/logo.png', Description='<p>' + 'x' * 400 + '</p>', Domain='not a domain')
        section = _run(['breach', 'ExampleStealer'], body=answer)[0]['responses'][0]
        values = {name: value for name, value, _ in _fields(section)}
        self.assertEqual(values['Flags'], 'unverified, malware, stealer log')
        self.assertEqual(values['Description'], 'x' * 300 + '…')
        self.assertNotIn('Logo', values)
        self.assertEqual([f for f in _fields(section) if f[0] == 'Domain'], [('Domain', 'not a domain', None)])
        self.assertEqual(section['tone'], 'warning')

    def test_only_a_flag_that_is_true_is_shown(self):
        answer = dict(ADOBE, IsSpamList='false', IsRetired=1, IsVerified='no')
        values = {name: value for name, value, _ in _fields(_run(['breach', 'Adobe'], body=answer)[0]['responses'][0])}
        self.assertNotIn('Flags', values)

    def test_no_such_breach(self):
        result, text, _ = _run(['breach', 'Nothing'], status=404, body=ValueError('empty'))
        self.assertEqual(text, 'HIBP has no breach named `Nothing`.')
        self.assertNotIn('uploads', result)

    def test_an_answer_that_is_no_breach(self):
        for body in ({}, {'PwnCount': 3}, ['Adobe']):
            with self.subTest(body=body):
                _, text, _ = _run(['breach', 'Adobe'], body=body)
                self.assertEqual(text, 'HIBP answered with something other than a breach.')


class EmailTests(unittest.TestCase):
    def test_an_address_asks_for_the_whole_breach_model(self):
        result, _, asked = _run(['email', 'user+tag@example.com'], body=[ADOBE, STEALER, 'x'])
        self.assertEqual(asked[0]['url'], API + 'breachedaccount/user%2Btag@example.com?truncateResponse=false')
        self.assertEqual(asked[0]['headers']['hibp-api-key'], 'hibp-key-123')
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['tone']), ('HIBP finds `user+tag@example.com` in 2 breach(es), newest first:', 'warning'))
        self.assertEqual(_fields(section, 0), [
            ('Breach', 'Example Stealer Logs', None), ('Domain', '-', None), ('Breach Date', '2025-01-12', None),
            ('Accounts', '1,200', None), ('Data Classes', 'Email addresses, Passwords, URLs, Usernames, +1', None)])
        self.assertEqual(_fields(section, 1)[:2], [('Breach', 'Adobe', None), ('Domain', 'adobe.com', 'domain-name')])
        self.assertTrue(result['uploads'][0]['filename'].startswith('hibp-email-'))

    def test_a_truncated_answer_shows_the_names(self):
        section = _run(['email', 'user@example.com'], body=[{'Name': 'Adobe'}])[0]['responses'][0]
        self.assertEqual(_fields(section), [('Breach', 'Adobe', None), ('Domain', '-', None), ('Breach Date', '-', None),
                                            ('Accounts', '-', None), ('Data Classes', '-', None)])

    def test_not_found_is_no_failure(self):
        for status, body in ((404, ValueError('empty')), (200, [])):
            with self.subTest(status=status):
                _, text, _ = _run(['email', 'user@example.com'], status=status, body=body)
                self.assertEqual(text, 'HIBP has no breach it can disclose for `user@example.com`.')
        _, text, _ = _run(['email', 'user@example.com'], body={'Name': 'Adobe'})
        self.assertEqual(text, 'HIBP answered with something other than a list of breaches.')

    def test_the_limit(self):
        answer = [dict(ADOBE, Name='B%d' % n, Title='B%d' % n, BreachDate='2020-01-%02d' % (n + 1)) for n in range(30)]
        section = _run(['email', 'user@example.com'], body=answer)[0]['responses'][0]
        self.assertEqual((len(section['records']), section['raw_markdown']), (25, '_The JSON file has the rest._'))
        self.assertEqual(_fields(section)[0][1], 'B29')


class DomainTests(unittest.TestCase):
    def test_a_domain_lists_its_addresses(self):
        answer = {'alias2': ['Adobe', 'Gawker', 'Stratfor'], 'Alias1': ['Adobe'], 'alias3': 'x'}
        result, _, asked = _run(['domain', 'Example.COM'], body=answer)
        self.assertEqual(asked[0]['url'], API + 'breacheddomain/example.com')
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'HIBP finds 3 breached email address(es) on `example.com`:')
        self.assertEqual([_fields(section, row) for row in range(3)], [
            [('Email Address', 'Alias1@example.com', None), ('Breaches', 'Adobe', None)],
            [('Email Address', 'alias2@example.com', None), ('Breaches', 'Adobe, Gawker, Stratfor', None)],
            [('Email Address', 'alias3@example.com', None), ('Breaches', '-', None)]])

    def test_nothing_and_not_allowed(self):
        for status, body, expected in (
                (404, ValueError('empty'), 'HIBP has no breached email address on `example.com`.'),
                (200, {}, 'HIBP has no breached email address on `example.com`.'),
                (200, ['x'], 'HIBP answered with something other than a list of addresses.'),
                (403, 'Domain not verified', 'HIBP does not allow this search with this key: `Domain not verified`.')):
            with self.subTest(status=status, body=body):
                _, text, _ = _run(['domain', 'example.com'], status=status, body=body)
                self.assertEqual(text, expected)


class InputTests(unittest.TestCase):
    def test_usage_bad_input_and_no_key(self):
        usage = 'HIBP: give a search type and a value: `@hibp email <address>`, `@hibp domain <domain>` or `@hibp breach <name>`.'
        for params, key, expected in (
                ([], 'k', usage), (['email'], 'k', usage), (['paste', 'x'], 'k', usage),
                (['email', 'not-an-address'], 'k', 'HIBP: `not-an-address` is not an email address.'),
                (['email', 'a/../b@example.com'], 'k', 'HIBP: `a/../b@example.com` is not an email address.'),
                (['domain', 'example'], 'k', 'HIBP: `example` is not a domain.'),
                (['breach', 'Adobe?x=1'], 'k', 'HIBP: `Adobe?x=1` is not a breach name.'),
                (['breach', '../breaches'], 'k', 'HIBP: `../breaches` is not a breach name.'),
                (['email', 'user@example.com'], '<your-api-key-here>',
                 'HIBP is not configured: an `email` or `domain` search needs `key` in `settings.py` (https://haveibeenpwned.com/API/Key).')):
            with self.subTest(params=params, key=key):
                _, text, asked = _run(params, key=key)
                self.assertEqual((text, asked), (expected, []))

    def test_a_breach_without_a_key_is_asked(self):
        _, _, asked = _run(['BREACH', 'Adobe'], body=ADOBE, key='<your-api-key-here>')
        self.assertEqual(len(asked), 1)


class FailureTests(unittest.TestCase):
    def test_what_hibp_says_is_wrong(self):
        for status, body, expected in (
                (400, ValueError('empty'), 'HIBP does not take `user@example.com` as an email address.'),
                (401, {'statusCode': 401, 'message': 'Access denied due to invalid `hibp-api-key`.'},
                 'HIBP refused the key: `Access denied due to invalid  hibp-api-key`. Check `key` in `settings.py`.'),
                (429, {'statusCode': 429, 'message': 'Rate limit is exceeded. Try again in 2 seconds.'},
                 'HIBP says the rate limit of this key is reached: `Rate limit is exceeded. Try again in 2 seconds`.'),
                (503, ValueError('html'), 'HIBP answered with HTTP 503.'),
                (200, ValueError('not json'), 'HIBP answered with something that is not JSON.')):
            with self.subTest(status=status):
                result, text, _ = _run(['email', 'user@example.com'], status=status, body=body)
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)

    def test_a_failed_request_gets_a_reply(self):
        _, text, _ = _run(['breach', 'Adobe'], body=ConnectionError('refused'))
        self.assertEqual(text, 'The HIBP lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
