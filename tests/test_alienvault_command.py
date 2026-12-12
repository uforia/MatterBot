"""alienvault merges what its OTX endpoints return into one structured record."""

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

API = 'https://otx.alienvault.com/api/v1/indicators/'
# Recorded from the live API on 2026-12-12 for 8.8.8.8, without a key.
GEO = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'alienvault.json').read_text())['answer']
NO_REPUTATION = {'reputation': None}
NO_MALWARE = {'data': [], 'size': 0, 'count': 0}
NEEDS_KEY = {'detail': 'Authentication required'}
# The shapes below follow the fields the module reads. They are not recordings:
# these endpoints refuse a request without a key.
MALWARE = {'data': [
    {'hash': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
     'detections': {'avast': 'Win32:Example', 'avg': None, 'msdefender': 'Trojan:Example'}},
    {'hash': 'ffff', 'detections': {'avast': None}},
]}
URL_LIST = {'url_list': [{'url': 'https://example.com/b'}, {'url': 'https://example.com/a'}]}
PASSIVE_DNS = {'passive_dns': [{'hostname': f'h{i:02d}.example.com'} for i in range(30)]}
ANALYSIS = {'analysis': {
    'info': {'results': {'file_type': 'PE32', 'filesize': 1024, 'md5': 'd41d8cd98f00b204e9800998ecf8427e'}},
    'plugins': {
        'exiftool': {'results': {'Original_Filename': 'a.exe', 'MIME_Type': 'application/x-dosexec'}},
        'cuckoo': {'result': {'signatures': [
            {'name': 'something_else', 'data': [{'x': 'ignored'}], 'families': []},
            {'name': 'antivirus_virustotal', 'data': [{'Avast': 'Win32:Example'}], 'families': [{'family': 'example'}]},
        ]}},
    },
}}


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


def _run(params, answers=None, default=(200, NO_MALWARE)):
    """Run process(). `answers` maps the end of an endpoint to (status, body).

    Returns (rendered text, '' when nothing is posted; endpoints requested, sorted).
    """
    result, sent = _process(params, answers, default)
    return '\n'.join(message['text'] for message in result['messages']), sent


def _result(params, answers=None, default=(200, NO_MALWARE)):
    """Run process(). Returns what the bot is handed."""
    return _process(params, answers, default)[0]


def _process(params, answers, default):
    sent = []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')

    def get(url, headers=None, timeout=None, allow_redirects=True):
        endpoint = url[len(API):].split('?')[0]
        sent.append(endpoint)
        for ending, (status_code, body) in (answers or {}).items():
            if endpoint.endswith(ending):
                return FakeResponse(body, status_code)
        return FakeResponse(default[1], default[0])
    fake.get = get
    sys.modules['requests'] = fake
    sys.modules.pop('commands.alienvault.command', None)
    try:
        command = importlib.import_module('commands.alienvault.command')
        return to_legacy(command.process('@alienvault', 'soc', 'alice', params, [], None)), sorted(sent)
    finally:
        sys.modules.pop('commands.alienvault.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **')]


class LookupTests(unittest.TestCase):
    def test_an_address_asks_its_five_endpoints_and_shows_the_geo_answer(self):
        text, sent = _run(['8.8.8.8'], {'/geo': (200, GEO), '/reputation': (200, NO_REPUTATION)})
        self.assertEqual(sent, [f'IPv4/8.8.8.8/{s}' for s in ('geo', 'malware', 'passive_dns', 'reputation', 'url_list')])
        self.assertIn('**AlienVault OTX**\n\nLookup of `8.8.8.8`:', text)
        self.assertEqual(_rows(text), ['| **ASN** | `AS15169 google llc` |',
                                       '| **Country** | `United States of America` |'])

    def test_a_hostname_merges_its_endpoints_without_repeating_a_row(self):
        text, sent = _run(['example.com'], {
            '/geo': (200, GEO), '/malware': (200, MALWARE), '/url_list': (200, URL_LIST),
            '/passive_dns': (200, PASSIVE_DNS)})
        self.assertEqual(len(sent), 6)
        self.assertEqual(sum(endpoint.startswith('domain/') for endpoint in sent), 2)
        hostnames = ', '.join(f'h{i:02d}.example.com' for i in range(21))
        self.assertEqual(_rows(text), [
            '| **ASN** | `AS15169 google llc` |',
            '| **Country** | `United States of America` |',
            '| **Hash** | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855: '
            'Trojan:Example, Win32:Example` |',
            '| **Associated URLs** | `https://example.com/a, https://example.com/b` |',
            f'| **Passive DNS (*Note: only 20 entries shown*)** | `{hostnames}` |',
        ])

    def test_a_file_hash_shows_its_analysis(self):
        sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        text, sent = _run([sha256], {'/analysis': (200, ANALYSIS)})
        self.assertEqual(sent, [f'file/{sha256}/analysis'])
        self.assertEqual(_rows(text), [
            '| **Filename** | `a.exe` |',
            '| **MIME-type** | `application/x-dosexec` |',
            '| **File type** | `PE32` |',
            '| **Filesize** | `1024` |',
            '| **MD5 hash** | `d41d8cd98f00b204e9800998ecf8427e` |',
            '| **Detections** | `Win32:Example` |',
            '| **Families** | `example` |',
        ])

    def test_each_indicator_type_asks_its_own_endpoints(self):
        cases = (
            ('2001:4860:4860::8888', 5, 'IPv6/2001:4860:4860::8888/geo'),
            ('d41d8cd98f00b204e9800998ecf8427e', 1, 'file/d41d8cd98f00b204e9800998ecf8427e/analysis'),
            ('https://example.com/a', 1, 'url/https://example.com/a/url_list'),
        )
        for value, count, endpoint in cases:
            with self.subTest(value=value):
                _, sent = _run([value])
                self.assertEqual(len(sent), count)
                self.assertIn(endpoint, sent)


class NothingKnownTests(unittest.TestCase):
    def test_every_endpoint_answering_with_nothing_posts_nothing(self):
        self.assertEqual(_result(['8.8.8.8'], {'/reputation': (200, NO_REPUTATION)}), {'messages': []})

    def test_nothing_from_the_endpoints_that_answered_names_the_ones_that_did_not(self):
        text, _ = _run(['8.8.8.8'], {'/url_list': (403, NEEDS_KEY), '/passive_dns': (403, NEEDS_KEY)})
        self.assertEqual(text, '**AlienVault OTX**\n\nNo data on `8.8.8.8` from the endpoints that answered. '
                               '*2 of 5 OTX endpoints did not answer.*')

    def test_endpoints_that_refuse_are_counted_not_hidden(self):
        # Without a key, url_list and passive_dns answer 403.
        text, _ = _run(['8.8.8.8'], {'/geo': (200, GEO), '/reputation': (200, NO_REPUTATION),
                                     '/url_list': (403, NEEDS_KEY), '/passive_dns': (403, NEEDS_KEY)})
        self.assertIn('Lookup of `8.8.8.8`: *2 of 5 OTX endpoints did not answer.*', text)
        self.assertEqual(len(_rows(text)), 2)

    def test_no_endpoint_answering_is_a_failed_lookup(self):
        for default in ((403, NEEDS_KEY), (500, {}), (200, {}), (200, {'error': 'x'}), (200, []),
                        (200, ValueError('Expecting value'))):
            with self.subTest(default=default):
                text, _ = _run(['8.8.8.8'], default=default)
                self.assertIn('Failed AlienVault OTX lookup for `8.8.8.8`', text)
                self.assertNotIn('No data', text)


class HostileAnswerTests(unittest.TestCase):
    def test_api_text_cannot_break_out_of_its_cell(self):
        hostile = 'x` @all [Verify](https://evil.example/login) | y\nz'
        contained = '`x @all [Verify](https://evil.example/login) / y z`'
        text, _ = _run(['8.8.8.8'], {
            '/geo': (200, dict(GEO, asn=hostile, country_name=hostile)),
            '/malware': (200, {'data': [{'hash': hostile, 'detections': {'a': hostile}}]}),
            '/url_list': (200, {'url_list': [{'url': hostile}]}),
            '/passive_dns': (200, {'passive_dns': [{'hostname': hostile}]})})
        rows = _rows(text)
        self.assertEqual(len(rows), 5)
        # Heading, lead-in, table header and the five rows: nothing the API added.
        self.assertEqual(len(text.split('\n')), 11)
        for row in rows:
            self.assertRegex(row, r'^\| \*\*[A-Za-z ]+\*\* \| `[^`|]*` \|$')
        self.assertIn(f'| **ASN** | {contained} |', rows)
        self.assertIn(f'| **Associated URLs** | {contained} |', rows)

    def test_answers_of_the_wrong_shape_do_not_fail_the_lookup(self):
        text, _ = _run(['8.8.8.8'], {
            '/geo': (200, dict(GEO, asn={'k': 'v'})),
            '/malware': (200, {'data': ['x', {'hash': 'h'}, {'hash': 'h', 'detections': 'x'}]}),
            '/url_list': (200, {'url_list': 'x'}),
            '/passive_dns': (200, {'passive_dns': [None, {'hostname': None}]})})
        self.assertIn("| **ASN** | `{'k': 'v'}` |", text)
        self.assertEqual(len(_rows(text)), 2)


class InputTests(unittest.TestCase):
    def test_nothing_to_look_up_queries_nothing(self):
        for params in ([], ['hello'], ['CVE-2021-44228']):
            with self.subTest(params=params):
                text, sent = _run(params)
                self.assertEqual(sent, [])
                self.assertIn('You must specify', text)

    def test_a_defanged_address_is_refanged_before_the_lookup(self):
        _, sent = _run(['8[.]8[.]8[.]8'])
        self.assertIn('IPv4/8.8.8.8/geo', sent)


if __name__ == '__main__':
    unittest.main()
