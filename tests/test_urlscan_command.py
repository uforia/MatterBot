"""urlscan returns its scans as structured records; links and fetches stay on the API host."""

import copy
import importlib
import json
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

from matterbot_structured import to_legacy  # noqa: E402

SEARCH_URL = 'https://urlscan.io/api/v1/search'
# The live API's answer to q=domain:example.org on 2026-12-12: ten scans that touched
# example.org, eight of them scans OF it.
RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'urlscan.json').read_text())['answer']
SAFE = {'verdicts': {'overall': {'malicious': False}}}
MALICIOUS = {'verdicts': {'overall': {'malicious': True}}}


def _one_scan(**changes):
    """The recorded answer cut down to its first scan, with fields replaced."""
    scan = copy.deepcopy(RECORDED['results'][0])
    for path, value in changes.items():
        target, *rest = path.split('__')
        if rest:
            scan[target][rest[0]] = value
        else:
            scan[target] = value
    return {'results': [scan]}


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


def _run(params, search=None, status_code=200, verdict=SAFE):
    """Run process(). Returns (rendered text, URLs requested, headers of each request)."""
    result, sent, carried = _process(params, search, status_code, verdict)
    return result['messages'][0]['text'], sent, carried


def _result(params, **kwargs):
    """Run process(). Returns (what the bot is handed, URLs requested)."""
    result, sent, _ = _process(params, kwargs.get('search'), 200, SAFE)
    return result, sent


def _process(params, search, status_code, verdict):
    sent, carried = [], []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')

    def get(url, headers=None, params=None, timeout=None, allow_redirects=True):
        sent.append(url)
        carried.append(dict(headers or {}))
        if url == SEARCH_URL:
            return FakeResponse(RECORDED if search is None else search, status_code)
        return FakeResponse(verdict)
    fake.get = get
    sys.modules['requests'] = fake
    sys.modules.pop('commands.urlscan.command', None)
    try:
        command = importlib.import_module('commands.urlscan.command')
        return to_legacy(command.process('@urlscan', 'soc', 'alice', params, [], None)), sent, carried
    finally:
        sys.modules.pop('commands.urlscan.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| `')]


class SearchTests(unittest.TestCase):
    def test_only_scans_of_the_domain_are_listed(self):
        text, sent, _ = _run(['example.org'])
        self.assertIn('Search results for `example.org`:', text)
        self.assertIn('| Timestamp | Title | IP | URL | Verdict | Details | Screenshot |', text)
        rows = _rows(text)
        self.assertEqual(len(rows), 8)
        self.assertNotIn('nodehop', text)
        # One search, then the result document of each listed scan.
        self.assertEqual(sent[0], SEARCH_URL)
        self.assertEqual(len(sent), 9)

    def test_a_row_carries_the_scan_and_links_to_it(self):
        row = _rows(_run(['example.org'])[0])[0]
        self.assertEqual(row, (
            '| `2026-12-12T00:32:17.636Z` | `Example Domain` | `172[.]66.157.237` | `hxxps://example[.]org/AA/` '
            '| Safe | [Details](https://urlscan.io/result/01a267aa-1b1b-743a-906a-70cae7d97927/) '
            '| [Screenshot](https://urlscan.io/screenshots/01a267aa-1b1b-743a-906a-70cae7d97927.png) |'))

    def test_the_verdict_follows_the_result_document(self):
        self.assertIn('| *MALICIOUS* |', _rows(_run(['example.org'], verdict=MALICIOUS)[0])[0])
        self.assertIn('| - | [Details]', _rows(_run(['example.org'], verdict={})[0])[0])

    def test_each_hostname_gets_its_own_section(self):
        text, sent, _ = _run(['example.org', 'example.net'], search={}, status_code=500)
        self.assertIn('Failed Urlscan lookup for `example.org`', text)
        self.assertIn('Failed Urlscan lookup for `example.net`', text)
        self.assertEqual(sent, [SEARCH_URL, SEARCH_URL])

    def test_a_search_that_finds_no_scan_of_the_domain_posts_nothing(self):
        # The module answers @ioc next to many others: nothing to add, nothing said.
        for search in ({'results': []}, {'results': [RECORDED['results'][3]]}):
            with self.subTest(search=len(search['results'])):
                result, sent = _result(['example.org'], search=search)
                self.assertEqual(result, {'messages': []})
                self.assertEqual(sent, [SEARCH_URL])

    def test_a_defanged_url_is_refanged_before_the_search(self):
        text, _, _ = _run(['hxxps://example[.]org/AA/'])
        self.assertEqual(len(_rows(text)), 5)


class HostPinningTests(unittest.TestCase):
    """The result and screenshot URLs come from the answer; neither may leave the API host."""

    def test_a_result_url_off_the_api_host_is_neither_fetched_nor_linked(self):
        for url in ('https://evil.example/api/v1/result/01a267aa-1b1b-743a-906a-70cae7d97927/',
                    'http://urlscan.io/api/v1/result/01a267aa-1b1b-743a-906a-70cae7d97927/',
                    'https://urlscan.io.evil.example/api/v1/result/01a267aa-1b1b-743a-906a-70cae7d97927/',
                    'https://urlscan.io/api/v1/result/x) [Reset password](https://evil.example/',
                    'https://user@urlscan.io/api/v1/result/01a267aa-1b1b-743a-906a-70cae7d97927/',
                    None, 5):
            with self.subTest(url=url):
                text, sent, _ = _run(['example.org'], search=_one_scan(result=url))
                self.assertEqual(sent, [SEARCH_URL])
                self.assertIn('| - | - | [Screenshot]', _rows(text)[0])
                self.assertNotIn('evil.example', text)

    def test_a_screenshot_url_off_the_api_host_is_not_linked(self):
        for url in ('https://evil.example/screenshots/01a267aa-1b1b-743a-906a-70cae7d97927.png',
                    'https://urlscan.io/screenshots/x.png) @channel [a](https://evil.example/', None):
            with self.subTest(url=url):
                text, _, _ = _run(['example.org'], search=_one_scan(screenshot=url))
                self.assertTrue(_rows(text)[0].endswith('| - |'))
                self.assertNotIn('evil.example', text)
                self.assertNotIn('@channel', text)

    def test_the_api_key_goes_only_to_the_api_host(self):
        _, sent, carried = _run(['example.org'])
        self.assertTrue(all(url.startswith('https://urlscan.io/api/v1/') for url in sent))
        self.assertTrue(all('api-key' in headers for headers in carried))


class HostileAnswerTests(unittest.TestCase):
    def test_api_text_cannot_break_out_of_its_cell(self):
        hostile = 'x` @all [Verify](https://evil.example/login) | y\nz'
        text, _, _ = _run(['example.org'], search=_one_scan(page__title=hostile, task__time=hostile))
        rows = _rows(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].count('`x @all [Verify](https://evil.example/login) ¦ y z`'), 2)
        self.assertEqual(len(text.split('\n')), 7)

    def test_a_scan_with_missing_fields_still_renders(self):
        text, _, _ = _run(['example.org'], search={'results': [
            {'task': {'url': 'https://example.org/'}}, 'x', {'task': 'x'}, {'page': {}}]})
        self.assertEqual(_rows(text), [])
        self.assertIn('| - | - | - | - | - | - | - |', text)


class FailureTests(unittest.TestCase):
    def test_each_failure_says_what_failed(self):
        cases = (
            (400, {}, 'Incorrect Urlscan query for `example.org`!'),
            (401, {}, 'Incorrect Urlscan API key or not configured!'),
            (429, {}, 'Urlscan lookup limit reached'),
            (500, {}, 'Failed Urlscan lookup for `example.org`'),
            (200, {}, 'Failed Urlscan lookup for `example.org`'),
            (200, {'results': 'x'}, 'Failed Urlscan lookup for `example.org`'),
            (200, [], 'Failed Urlscan lookup for `example.org`'),
        )
        for status_code, answer, expected in cases:
            with self.subTest(status_code=status_code, answer=answer):
                text, sent, _ = _run(['example.org'], search=answer, status_code=status_code)
                self.assertIn(expected, text)
                self.assertEqual(sent, [SEARCH_URL])

    def test_a_body_that_is_not_json_does_not_leak_into_the_channel(self):
        text, _, _ = _run(['example.org'], search=ValueError('Expecting value: line 1'))
        self.assertEqual(text, 'The Urlscan lookup failed; see the bot log for details.')

    def test_nothing_to_look_up_queries_nothing(self):
        for params in ([], ['hello'], ['192.0.2.0/24'], ['d41d8cd98f00b204e9800998ecf8427e']):
            with self.subTest(params=params):
                text, sent, _ = _run(params)
                self.assertEqual(sent, [])
                self.assertIn('You must specify an IP address, a domain, a hostname, a URL or a SHA-256!', text)


if __name__ == '__main__':
    unittest.main()
