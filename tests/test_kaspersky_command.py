"""kaspersky looks a value up in Kaspersky OpenTIP and shows the answer as a card, from the fields the lookup pages document."""

import copy
import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

BASE = 'https://opentip.kaspersky.com/api/v1/'
KEY = {'APIURL': {'kaspersky': {'url': BASE, 'key': 'test-key'}}}
SHA256 = 'a' * 63 + 'b'

# Answers in the shape of https://opentip.kaspersky.com/Help/Doc_data/en-US/HashLookupAPI.htm and the IP, domain
# and URL lookup pages; the values are made up.
HASH = {'Zone': 'Red',
        'FileGeneralInfo': {'FileStatus': 'Malware', 'Sha256': SHA256, 'Size': 1024, 'Type': 'PE32', 'HitsCount': 10},
        'DetectionsInfo': [{'LastDetectDate': '2026-12-01T00:00:00Z', 'Zone': 'Red', 'DetectionName': 'Trojan.Win32.Agent',
                            'DetectionMethod': 'Signature',
                            'DescriptionUrl': 'https://threats.kaspersky.com/en/threat/Trojan.Win32.Agent/'}]}
IP = {'Zone': 'Green', 'IpGeneralInfo': {'Status': 'known', 'CountryCode': 'US', 'HitsCount': 100, 'Ip': '192.0.2.1',
                                         'Categories': ['DNS', 'Hosting']}}
DOMAIN = {'Zone': 'Grey', 'DomainGeneralInfo': {'Domain': 'example.com', 'Ipv4Count': 1, 'FilesCount': 0, 'UrlsCount': 3,
                                                'Categories': ['General']}}
URL = {'Zone': 'Orange', 'UrlGeneralInfo': {'Url': 'https://example.com/a', 'Host': 'example.com', 'Ipv4Count': 1,
                                            'Categories': ['Phishing']}}


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return copy.deepcopy(self._payload)


def _run(params, status=200, payload=None, settings=KEY):
    """process() with OpenTIP answering (status, payload); returns (the result, its text, the requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.kaspersky.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs))
            if payload == 'raise':
                raise command.requests.RequestException(f'GET {url} refused')
            return _Answer(status, payload)

        command.requests.get = get
        result = command.process('@kaspersky', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(m['text'] for m in to_legacy(result)['messages'])
        return result, text, asked


def _fields(result, section=0):
    return {field['name']: field for field in result['responses'][section]['records'][0]['fields']}


class RequestTests(unittest.TestCase):
    def test_each_kind_of_value_asks_its_lookup(self):
        for value, endpoint, request in ((SHA256.upper(), 'hash', SHA256), ('192.0.2.1', 'ip', '192.0.2.1'),
                                         ('Example[.]com', 'domain', 'example.com'),
                                         ('hxxps://example[.]com/A', 'url', 'https://example.com/A')):
            with self.subTest(value=value):
                _, _, asked = _run([value], payload={'Zone': 'Grey'})
                (url, kwargs), = asked
                self.assertEqual((url, kwargs['params']), (BASE + 'search/' + endpoint, {'request': request}))
                self.assertEqual(kwargs['headers']['x-api-key'], 'test-key')
                self.assertIs(kwargs['allow_redirects'], False)

    def test_without_a_key_nothing_is_sent(self):
        _, text, asked = _run(['192.0.2.1'], settings={})
        self.assertEqual(asked, [])
        self.assertTrue(text.startswith('Kaspersky OpenTIP is not configured.'))

    def test_nothing_or_no_indicator_gets_no_reply(self):
        for params in ([], ['not an indicator'], ['fe80::1%`@all`'], ['192.0.2.0/24']):
            with self.subTest(params=params):
                result, _, asked = _run(params)
                self.assertEqual((result, asked), ({'messages': []}, []))


class AnswerTests(unittest.TestCase):
    def test_a_file(self):
        result, text, _ = _run([SHA256], payload=HASH)
        self.assertTrue(text.startswith(f'**Kaspersky OpenTIP**\n\nOpenTIP record for `{SHA256}` (SHA256):'))
        fields = _fields(result)
        self.assertEqual({name: field['value'] for name, field in fields.items()},
                         {'Zone': 'Red (dangerous)', 'File Status': 'Malware', 'File Type': 'PE32', 'File Size': 1024,
                          'Hits': 10, 'SHA256': SHA256})
        self.assertEqual(result['responses'][0]['tone'], 'danger')

    def test_a_detection_shows_its_name_and_links_its_description(self):
        result, text, _ = _run([SHA256], payload=HASH)
        self.assertEqual(result['responses'][1]['paragraph'], 'Detections (1 of 1)')
        self.assertIn('| `Trojan.Win32.Agent` | `Signature` | `Red` | `2026-12-01T00:00:00Z` | '
                      '[threats.kaspersky.com](https://threats.kaspersky.com/en/threat/Trojan.Win32.Agent/) |', text)

    def test_a_description_elsewhere_is_not_linked(self):
        for url in ('https://example.com/threat', 'https://threats.kaspersky.com/a)b', 'javascript:alert(1)', 7):
            with self.subTest(url=url):
                answer = copy.deepcopy(HASH)
                answer['DetectionsInfo'][0]['DescriptionUrl'] = url
                result, text, _ = _run([SHA256], payload=answer)
                description = result['responses'][1]['records'][0]['fields'][-1]
                self.assertEqual(description['value'], '-')
                self.assertNotIn('example.com/threat', text)

    def test_the_categories_are_read_from_the_general_information(self):
        for value, answer, categories in (('192.0.2.1', IP, 'DNS, Hosting'), ('example.com', DOMAIN, 'General'),
                                          ('https://example.com/a', URL, 'Phishing')):
            with self.subTest(value=value):
                self.assertEqual(_fields(_run([value], payload=answer)[0])['Categories']['value'], categories)

    def test_categories_past_the_limit_are_counted(self):
        answer = copy.deepcopy(IP)
        answer['IpGeneralInfo']['Categories'] = ['A', 'B', 'C']
        result = _run(['192.0.2.1'], payload=answer, settings=dict(KEY, MAX_CATEGORIES=2))[0]
        self.assertEqual(_fields(result)['Categories']['value'], 'A, B, …(+1 more)')

    def test_detections_past_the_limit_are_counted(self):
        answer = copy.deepcopy(HASH)
        answer['DetectionsInfo'] *= 3
        result = _run([SHA256], payload=answer, settings=dict(KEY, MAX_DETECTIONS=2))[0]
        self.assertEqual(result['responses'][1]['paragraph'], 'Detections (2 of 3)')
        self.assertEqual(result['responses'][1]['raw_markdown'], '_…1 more detection(s) not shown._')

    def test_addresses_and_names_are_typed_so_they_are_defanged(self):
        self.assertEqual(_fields(_run(['192.0.2.1'], payload=IP)[0])['IP']['stixtype'], 'ipv4-addr')
        answer = copy.deepcopy(IP)
        answer['IpGeneralInfo']['Ip'] = '2001:db8::1'
        self.assertEqual(_fields(_run(['2001:db8::1'], payload=answer)[0])['IP']['stixtype'], 'ipv6-addr')
        self.assertEqual(_fields(_run(['example.com'], payload=DOMAIN)[0])['Domain']['stixtype'], 'domain-name')
        _, text, _ = _run(['https://example.com/a'], payload=URL)
        self.assertIn('| **URL** | `hxxps://example[.]com/a` |', text)
        self.assertIn('| **Host** | `example[.]com` |', text)

    def test_each_zone_its_meaning_and_colour(self):
        for zone, value, tone in (('Red', 'Red (dangerous)', 'danger'), ('Orange', 'Orange (not trusted)', 'danger'),
                                  ('Yellow', 'Yellow (adware and other)', 'warning'),
                                  ('Green', 'Green (no threats detected)', 'good'), ('Grey', 'Grey (no data)', None),
                                  ('Purple', 'Purple', None)):
            with self.subTest(zone=zone):
                result = _run(['192.0.2.1'], payload={'Zone': zone})[0]
                self.assertEqual(_fields(result)['Zone']['value'], value)
                self.assertEqual(result['responses'][0].get('tone'), tone)

    def test_a_value_with_a_backtick_stays_in_its_code_span(self):
        _, text, _ = _run(['https://example.com/a`@all`'], payload={'Zone': 'Grey'})
        self.assertIn('OpenTIP record for `https://example.com/a@all` (URL):', text)


class FailureTests(unittest.TestCase):
    def test_the_documented_statuses(self):
        for status, reply in ((401, 'Kaspersky OpenTIP: authentication failed — check `key`.'),
                              (403, 'Kaspersky OpenTIP: the quota or request limit is reached (HTTP 403).'),
                              (429, 'Kaspersky OpenTIP: the quota or request limit is reached (HTTP 429).'),
                              (404, 'Kaspersky OpenTIP: no record for `192.0.2.1` (IP).'),
                              (400, 'Kaspersky OpenTIP returned HTTP 400.'), (414, 'Kaspersky OpenTIP returned HTTP 414.')):
            with self.subTest(status=status):
                self.assertEqual(_run(['192.0.2.1'], status=status, payload={})[1], reply)

    def test_an_answer_that_is_not_one(self):
        for payload, reply in ((ValueError('not JSON'), 'Kaspersky OpenTIP returned a non-JSON response.'),
                               ([], 'Kaspersky OpenTIP: unrecognised response shape for `192.0.2.1`.'),
                               ({'IpGeneralInfo': {}}, 'Kaspersky OpenTIP: unrecognised response shape for `192.0.2.1`.')):
            with self.subTest(payload=payload):
                self.assertEqual(_run(['192.0.2.1'], payload=payload)[1], reply)

    def test_a_request_that_raises_gets_a_reply_without_the_exception_text(self):
        _, text, _ = _run(['192.0.2.1'], payload='raise')
        self.assertEqual(text, 'The Kaspersky OpenTIP lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
