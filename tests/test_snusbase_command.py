"""snusbase searches the right column, hides secrets by default, and is not offered to the AI."""

import contextlib
import importlib
import io
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

URL = 'https://api.snusbase.ge/data/search'
# The example answer of /data/search in the Snusbase API documentation, with
# example.com for its address and a second breach added. Not a recorded answer:
# that takes an account.
ANSWER = {
    'took': 31.714,
    'size': 1233,
    'results': {
        '2123_BREACHFORUMS_BF_323K_HACKING_012026': [{
            'username': 'avvd', 'email': 'user@example.com', 'lastip': '127.0.0.9',
            'hash': '$argon2i$v=19$m=65536,t=4,p=1$NVphazc1SUg3YUVxNFV3Nw$EmshtvIzcwhG8lnDTsl0XvzCyg7h8k+Qr3tgTQihvZI',
            'salt': 'Wlwirmmh', 'uid': '331153', 'created': '1729340505', 'updated': '1729341708',
        }],
        '0012_IMGUR_COM_1753K_SOCIAL_092013': [
            {'email': 'user@example.com', 'password': 'hunter2'},
            {'email': 'user@example.com', 'username': 'second'},
        ],
    },
}


def _run(params, payload=None, status=200, settings=None, headers=None):
    """process(params) with the API answering `payload`. Returns (reply text, requests sent)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.snusbase.command')
        harness._set_keys(command.settings)
        for name, setting in (settings or {}).items():
            setattr(command.settings, name, setting)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, ANSWER if payload is None else payload, None
        if headers:
            real = wire.request

            def request(*args, **kwargs):
                response = real(*args, **kwargs)
                response.headers.update(headers)
                return response
            sys.modules['requests'].post = lambda url, **kw: request('post', url, **kw)
        with contextlib.redirect_stdout(io.StringIO()):
            out = to_legacy(command.process('@snusbase', 'soc', 'alice', list(params), [], None))
        return '\n'.join(m['text'] for m in out['messages']), list(wire.calls)


def _sent(calls):
    """The JSON body of the one request."""
    carried = calls[0]['carried']
    return json.loads(carried[carried.rindex('None') + 4:].replace("'", '"'))


class SearchTypeTests(unittest.TestCase):
    def test_the_first_word_names_the_column(self):
        for typed, column, term in ((('email', 'a@example.com'), 'email', 'a@example.com'),
                                    (('username', 'jdoe'), 'username', 'jdoe'),
                                    (('ip', '8.8.8.8'), 'lastip', '8.8.8.8'),
                                    (('ip', '8[.]8[.]8[.]8'), 'lastip', '8.8.8.8'),
                                    (('username', 'j[.]doe'), 'username', 'j[.]doe'),
                                    (('domain', 'example.com'), '_domain', 'example.com'),
                                    (('hash', 'abc'), 'hash', 'abc'),
                                    (('NAME', 'John', 'Doe'), 'name', 'John Doe')):
            with self.subTest(typed=typed):
                _, calls = _run(typed)
                self.assertEqual([call['url'] for call in calls], [URL])
                self.assertEqual(_sent(calls), {'terms': [term], 'types': [column]})

    def test_a_recognisable_value_needs_no_first_word(self):
        for value, column, term in (('a@example.com', 'email', 'a@example.com'),
                                    ('a[@]example[.]com', 'email', 'a@example.com'),
                                    ('8.8.8.8', 'lastip', '8.8.8.8'),
                                    ('8[.]8[.]8[.]8', 'lastip', '8.8.8.8'),
                                    ('example.com', '_domain', 'example.com'),
                                    ('d41d8cd98f00b204e9800998ecf8427e', 'hash', 'd41d8cd98f00b204e9800998ecf8427e')):
            with self.subTest(value=value):
                _, calls = _run([value])
                self.assertEqual(_sent(calls), {'terms': [term], 'types': [column]})

    def test_anything_else_is_not_searched(self):
        for typed in (['jdoe'], ['John', 'Doe'], ['email'], ['password', 'hunter2'], ['https://example.com/a'],
                      ['username', 'x' * 257], []):
            with self.subTest(typed=typed):
                text, calls = _run(typed)
                self.assertEqual(calls, [])
                self.assertTrue(text.startswith('Usage:'))

    def test_wildcards_are_never_switched_on(self):
        _, calls = _run(['username', 'jd%'])
        self.assertNotIn('wildcard', _sent(calls))


class OutputTests(unittest.TestCase):
    def test_secrets_are_hidden_by_default(self):
        text, _ = _run(['user@example.com'])
        for secret in ('hunter2', 'argon2i', 'Wlwirmmh'):
            self.assertNotIn(secret, text)
        self.assertIn('Passwords, hashes and salts are hidden.', text)
        self.assertIn('| `2123_BREACHFORUMS_BF_323K_HACKING_012026` | `user@example.com` | `avvd` | - '
                      '| `127[.]0.0.9` | - | `present, hidden` | `present, hidden` | `uid, created, updated` |', text)
        self.assertIn('| `0012_IMGUR_COM_1753K_SOCIAL_092013` | `user@example.com` | - | - | - '
                      '| `present, hidden` | - | - | - |', text)

    def test_secrets_are_shown_when_the_operator_says_so(self):
        text, _ = _run(['user@example.com'], settings={'SHOW_SECRETS': True})
        for secret in ('`hunter2`', 'argon2i', '`Wlwirmmh`'):
            self.assertIn(secret, text)
        self.assertNotIn('hidden', text)

    def test_the_totals_are_the_ones_snusbase_gives(self):
        text, _ = _run(['user@example.com'])
        self.assertIn('1233 records in 2 breaches for `user@example.com`; 3 shown.', text)

    def test_a_last_ip_is_typed_only_when_it_is_an_address(self):
        answer = {'size': 3, 'results': {'SITE': [{'email': 'a@example.com', 'lastip': '2001:db8::1'},
                                                  {'email': 'b@example.com', 'lastip': 'unknown'},
                                                  {'email': 'c@example.com', 'lastip': 'http://a:b'}]}}
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.snusbase.command')
            harness._set_keys(command.settings)
            wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, answer, None
            with contextlib.redirect_stdout(io.StringIO()):
                reply = command.process('@snusbase', 'soc', 'alice', ['a@example.com'], [], None)
        fields = [{f['name']: f for f in record['fields']}['Last IP'] for record in reply['responses'][0]['records']]
        self.assertEqual([field.get('stixtype') for field in fields], ['ipv6-addr', None, None])

    def test_the_rows_are_cut_to_entries(self):
        text, _ = _run(['user@example.com'], settings={'ENTRIES': 1})
        self.assertIn('; 1 shown.', text)
        self.assertNotIn('IMGUR', text)

    def test_no_record_is_said_in_words(self):
        text, _ = _run(['username', 'no`body'], payload={'took': 1.0, 'size': 0, 'results': {}})
        self.assertEqual(text, 'Snusbase has no records for `nobody`.')


class RequestTests(unittest.TestCase):
    def test_the_key_is_in_a_header_and_no_redirect_is_followed(self):
        _, calls = _run(['user@example.com'])
        self.assertIn('"Auth": "%s"' % harness.SENTINEL, calls[0]['carried'])
        self.assertNotIn(harness.SENTINEL, calls[0]['url'] + calls[0]['params'])
        self.assertIs(calls[0]['allow_redirects'], False)

    def test_without_a_key_nothing_is_asked(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.snusbase.command')
            with contextlib.redirect_stdout(io.StringIO()):
                out = to_legacy(command.process('@snusbase', 'soc', 'alice', ['a@example.com'], [], None))
        self.assertEqual(out['messages'][0]['text'], 'Snusbase is not configured. Set `key` in `settings.py`.')
        self.assertEqual(wire.calls, [])

    def test_snusbase_own_message_is_shown(self):
        # "Detailed error messages are provided in the errors array ... safe to display" (API documentation).
        self.assertEqual(_run(['a@example.com'], {'errors': ['Term `too` short|', 'line\nbreak']}, 400)[0],
                         'Snusbase refused the search value: `Term  too  short ; linebreak`')

    def test_failures_are_told_apart(self):
        self.assertIn('activation code', _run(['a@example.com'], {}, 401)[0])
        self.assertEqual(_run(['a@example.com'], {}, 400)[0], 'Snusbase refused the search value.')
        self.assertEqual(_run(['a@example.com'], {}, 429)[0], 'Snusbase search limit reached, try again later ...')
        self.assertEqual(_run(['a@example.com'], {}, 429, headers={'X-Rate-Limit-Reset': '600'})[0],
                         'Snusbase search limit reached, try again in about 11 minutes ...')
        for payload in ({}, [], {'results': []}, {'errors': ['x']}):
            self.assertEqual(_run(['a@example.com'], payload)[0], 'Failed Snusbase search, try again later ...')

    def test_it_is_kept_away_from_ioc_and_from_the_ai(self):
        with harness._isolated(REPO_ROOT):
            cmdutils = importlib.import_module('commands.cmdutils')
            command = importlib.import_module('commands.snusbase.command')
            self.assertNotIn('@ioc', command.settings.BINDS)
            self.assertEqual(cmdutils.declared(command.process),
                             {'accepts': None, 'aitool': False, 'ai_accepts': None, 'window': False})
            self.assertIs(command.settings.SHOW_SECRETS, False)


if __name__ == '__main__':
    unittest.main()
