"""netapi renders a verdict only from an answer that carries one."""

import importlib
import sys
import types
import unittest
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

from matterbot_structured import to_legacy  # noqa: E402

APIURL = 'https://netapi.com/api-json/?method=compromised-check&value='

# Shapes as the live API returned them on 2026-12-11.
LISTED_IP = {
    "value": "1.0.166.69", "type": "ip", "listed_now": True, "listed_ever": True,
    "matched_value": "1.0.166.69", "first_seen": "2026-11-03",
    "last_seen": "2026-12-11 08:07:15 UTC",
    "block_reason": "NetAPI network sensors: service exploit", "threat_type": None,
    "registrar": None, "lists": {"page": "https://netapi.com/compromised-ips/"},
}
CLEAN_DOMAIN = {
    "value": "example.com", "type": "domain", "listed_now": False, "listed_ever": False,
    "matched_value": None, "first_seen": None, "last_seen": None, "block_reason": None,
    "threat_type": None, "registrar": None,
    "lists": {"page": "https://netapi.com/compromised-urls/"},
}
INVALID_VALUE = {"error": {"code": "invalid_value", "message": "Not a valid domain name or IP address."}}


class FakeResponse(object):
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _run(params, payload=None, status_code=200):
    """Run process() with the API answering `payload`. Returns (result, URLs requested)."""
    sent = []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')
    fake.RequestException = Exception
    fake.utils = types.SimpleNamespace(quote=urllib.parse.quote)

    def get(url, headers=None, timeout=None):
        sent.append(url)
        return FakeResponse(LISTED_IP if payload is None else payload, status_code)
    fake.get = get
    sys.modules['requests'] = fake
    sys.modules.pop('commands.netapi.command', None)
    try:
        command = importlib.import_module('commands.netapi.command')
        return command.process('@netapi', 'soc', 'alice', params, [], None), sent
    finally:
        sys.modules.pop('commands.netapi.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


def _text(result):
    """The message the bot posts: the module returns structured data on success."""
    return to_legacy(result)['messages'][0]['text']


class VerdictTests(unittest.TestCase):
    def test_a_listed_address_shows_the_verdict_and_its_evidence(self):
        result, sent = _run(['1.0.166.69'])
        self.assertEqual(sent, [APIURL + '1.0.166.69'])
        text = _text(result)
        for expected in (':exclamation: Listed now', '`NetAPI network sensors: service exploit`',
                         '`2026-11-03`', '`2026-12-11 08:07:15 UTC`',
                         'https://netapi.com/compromised-ips/'):
            self.assertIn(expected, text)
        # The match is the query itself, so it is not repeated as its own row.
        self.assertNotIn('**Matched**', text)

    def test_a_domain_listed_through_its_parent_names_the_parent(self):
        answer = dict(CLEAN_DOMAIN, value='a.evil.example', listed_now=True, listed_ever=True,
                      matched_value='evil.example', block_reason='phishing')
        text = _text(_run(['a.evil.example'], payload=answer)[0])
        self.assertIn(':exclamation: Listed now', text)
        self.assertIn('| **Matched** | `evil[.]example` |', text)

    def test_a_past_listing_is_not_reported_as_current(self):
        answer = dict(LISTED_IP, listed_now=False)
        text = _text(_run(['1.0.166.69'], payload=answer)[0])
        self.assertIn(':warning: Listed in the past', text)
        self.assertNotIn('Listed now', text)

    def test_a_clean_domain_is_not_listed(self):
        text = _text(_run(['example.com'], payload=CLEAN_DOMAIN)[0])
        self.assertIn(':heavy_minus_sign: Not listed', text)
        self.assertNotIn('**First Seen**', text)

    def test_an_answer_without_the_verdict_fields_is_a_failed_lookup(self):
        for answer in ({}, {'value': '1.0.166.69'}, {'listed_now': False}, INVALID_VALUE, []):
            with self.subTest(answer=answer):
                text = _text(_run(['1.0.166.69'], payload=answer)[0])
                self.assertIn('Failed NetAPI lookup', text)
                self.assertNotIn('Not listed', text)


class FailureTests(unittest.TestCase):
    def test_an_api_error_is_a_failed_lookup(self):
        text = _text(_run(['1.0.166.69'], payload=INVALID_VALUE, status_code=400)[0])
        self.assertIn('Failed NetAPI lookup', text)

    def test_the_rate_limit_says_so(self):
        text = _text(_run(['1.0.166.69'], payload={}, status_code=429)[0])
        self.assertIn('limit reached', text)

    def test_a_body_that_is_not_json_does_not_leak_into_the_channel(self):
        text = _text(_run(['1.0.166.69'], payload=ValueError('Expecting value: line 1'))[0])
        self.assertEqual(text, 'The NetAPI lookup failed; see the bot log for details.')


class HostileAnswerTests(unittest.TestCase):
    """The API controls these strings; they must not post mentions, links or table rows."""

    def test_api_text_cannot_break_out_of_its_cell(self):
        answer = dict(LISTED_IP, block_reason='x` @all [Verify](https://evil.example/login) | y\nz',
                      first_seen='2026-11-03`', registrar={'name': 'r` @here `'})
        lines = _text(_run(['1.0.166.69'], payload=answer)[0]).splitlines()
        self.assertIn('| **Reason** | `x @all [Verify](https://evil.example/login) / y z` |', lines)
        self.assertIn('| **First Seen** | `2026-11-03` |', lines)
        self.assertIn('| **Registrar** | `r @here ` |', lines)

    def test_a_list_page_off_netapi_is_not_rendered(self):
        for page in ('@channel [Reset password](https://evil.example)', 'https://evil.example/',
                     'https://netapi.com/x [a](https://evil.example)', 'https://netapi.com.evil.example/'):
            with self.subTest(page=page):
                answer = dict(LISTED_IP, lists={'page': page})
                text = _text(_run(['1.0.166.69'], payload=answer)[0])
                self.assertNotIn('**List**', text)
                self.assertNotIn('evil.example', text)
                self.assertNotIn('@channel', text)


class InputTests(unittest.TestCase):
    def test_a_defanged_address_is_refanged_before_the_lookup(self):
        _, sent = _run(['1[.]0[.]166[.]69'])
        self.assertEqual(sent, [APIURL + '1.0.166.69'])

    def test_other_indicator_types_query_nothing(self):
        for value in ('2001:4860:4860::8888', '10.0.0.0/8', 'https://example.com/x',
                      'd41d8cd98f00b204e9800998ecf8427e', 'hello'):
            with self.subTest(value=value):
                result, sent = _run([value])
                self.assertEqual(sent, [])
                self.assertIn('You must specify an IPv4 address or a domain', _text(result))

    def test_no_argument_queries_nothing(self):
        result, sent = _run([])
        self.assertEqual(sent, [])
        self.assertIn('You must specify', _text(result))


if __name__ == '__main__':
    unittest.main()
