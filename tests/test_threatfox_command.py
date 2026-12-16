"""threatfox shows the IOCs ThreatFox lists as a table, and replies to every failed answer."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

MD5 = 'd41d8cd98f00b204e9800998ecf8427e'
SHA1 = 'da39a3ee5e6b4b0d3255bfef95601890afd80709'
SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'


def _ioc(number, ioc, seen='2026-11-01 00:00:00 UTC', **extra):
    return dict({'id': str(number), 'ioc': ioc, 'ioc_type': 'ip:port', 'threat_type_desc': 'Botnet C&C',
                 'malware_printable': 'Cobalt Strike', 'confidence_level': 75, 'first_seen': seen, 'tags': ['c2']}, **extra)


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


def _run(params, status=200, payload=None, key='k3y'):
    """process() with ThreatFox answering `payload`: (result, rendered text, the requests sent)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.threatfox.command')
        command.settings.APIURL['threatfox']['key'] = key
        asked = []

        def post(url, **kwargs):
            asked.append((url, kwargs))
            return _Answer(status, payload if payload is not None else {'query_status': 'no_result'})

        command.requests.post = post
        result = command.process('@tf', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked


class LookupTests(unittest.TestCase):
    def test_an_address_and_its_ports(self):
        answer = {'query_status': 'ok', 'data': [
            _ioc(3, '192.0.2.1:443'), _ioc(2, 'http://192.0.2.1/gate.php', ioc_type='url'),
            # ThreatFox's search is a wildcard one: an IOC holding a longer address is dropped.
            _ioc(1, '192.0.2.10:80'), _ioc(4, '11.192.0.2.1:80')]}
        result, text, asked = _run(['192.0.2.1'], payload=answer)
        [(url, kwargs)] = asked
        self.assertEqual((url, kwargs['json']), ('https://threatfox-api.abuse.ch/api/v1/', {'query': 'search_ioc', 'search_term': '192.0.2.1'}))
        self.assertEqual(kwargs['headers']['Auth-Key'], 'k3y')
        self.assertIs(kwargs['allow_redirects'], False)
        # The renderer defangs each IOC by its STIX type.
        self.assertIn('| `192[.]0.2.1:443` | `Cobalt Strike` | `Botnet C&C` | `75%` | `2026-11-01 00:00:00 UTC` | `c2` | '
                      '[ThreatFox](https://threatfox.abuse.ch/ioc/3/) |', text)
        self.assertIn('`hxxp://192[.]0.2.1/gate.php`', text)
        shown = [record['fields'][0]['value'] for record in result['responses'][0]['records']]
        self.assertEqual(shown, ['192.0.2.1:443', 'http://192.0.2.1/gate.php'])
        self.assertEqual(result['responses'][0]['tone'], 'danger')
        self.assertEqual([record['fields'][0]['stixtype'] for record in result['responses'][0]['records']], ['ipv4-addr', 'url'])

    def test_an_address_with_its_port(self):
        self.assertEqual(_run(['192.0.2.1:443'])[2][0][1]['json'], {'query': 'search_ioc', 'search_term': '192.0.2.1'})

    def test_a_domain_and_a_url_are_matched_exactly(self):
        # On main, neither was asked.
        for value, term in (('Example.COM', 'example.com'), ('hxxps://example[.]com/Gate.php?a=1', 'https://example.com/Gate.php?a=1')):
            with self.subTest(value=value):
                self.assertEqual(_run([value])[2][0][1]['json'], {'query': 'search_ioc', 'search_term': term, 'exact_match': True})

    def test_hashes(self):
        answer = {'query_status': 'ok', 'data': [_ioc(9, 'http://example.com/gate.php', ioc_type='url')]}
        for value in (MD5, SHA256.upper()):
            with self.subTest(value=value):
                _, text, asked = _run([value], payload=answer)
                self.assertEqual(asked[0][1]['json'], {'query': 'search_hash', 'hash': value.lower()})
                self.assertIn(f'ThreatFox IOCs for the sample `{value.lower()}`:', text)
                self.assertIn('`hxxp://example[.]com/gate.php`', text)
        # On main a SHA1 went to search_hash, which the docs list for MD5 and SHA256 only.
        self.assertEqual(_run([SHA1])[0:3:2], ({'messages': []}, []))

    def test_newest_first_at_most_ten(self):
        answer = {'query_status': 'ok', 'data': [_ioc(n, f'192.0.2.1:{1000 + n}', seen=f'2026-11-{n:02d} 00:00:00 UTC') for n in range(1, 13)]}
        result, text, _ = _run(['192.0.2.1'], payload=answer)
        shown = [record['fields'][0]['value'] for record in result['responses'][0]['records']]
        self.assertEqual(shown, [f'192.0.2.1:{1000 + n}' for n in range(12, 2, -1)])
        self.assertIn('_The newest 10 of 12 are shown._', text)

    def test_api_text_stays_data(self):
        # On main, a backtick in the malware name or a tag ended its code span.
        answer = {'query_status': 'ok', 'data': [_ioc('7 ', '192.0.2.1:80', malware_printable='Mal`ware', tags=['a`b'], confidence_level='x')]}
        result, text, _ = _run(['192.0.2.1'], payload=answer)
        fields = {field['name']: field for field in result['responses'][0]['records'][0]['fields']}
        self.assertEqual((fields['Malware']['value'], fields['Tags']['value']), ('Mal`ware', 'a`b'))
        self.assertNotIn('stixtype', fields['Malware'])
        self.assertEqual((fields['Reference']['value'], fields['Confidence']['value']), ('-', '-'))
        self.assertNotIn('threatfox.abuse.ch/ioc/', text)


class FailureTests(unittest.TestCase):
    def test_every_failed_answer_gets_a_reply(self):
        for status, payload, expected in (
                (401, {}, 'ThreatFox refused the key (HTTP 401).'),
                (403, {}, 'ThreatFox refused the key (HTTP 403).'),
                (429, {}, 'ThreatFox: rate-limited (HTTP 429).'),
                (500, ValueError('x'), 'ThreatFox sent no JSON for `192.0.2.1` (HTTP 500).'),
                (200, {'data': []}, 'ThreatFox answered HTTP 200 to the lookup of `192.0.2.1`, without a query status.'),
                (200, {'query_status': 'illegal_search_term'}, 'ThreatFox answered `illegal_search_term` for `192.0.2.1` (HTTP 200).')):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run(['192.0.2.1'], status, payload)[1], expected)

    def test_what_threatfox_does_not_list_gets_no_reply(self):
        for payload in ({'query_status': 'no_result'}, {'query_status': 'no_results'}, {'query_status': 'ok', 'data': []},
                        {'query_status': 'ok', 'data': [_ioc(1, '192.0.2.10:80')]}):
            with self.subTest(payload=payload):
                self.assertEqual(_run(['192.0.2.1'], payload=payload)[0], {'messages': []})

    def test_nothing_is_sent_for_what_it_does_not_take(self):
        for params in ([], ['2001:db8::1'], ['hello'], ['CVE-2021-44228']):
            with self.subTest(params=params):
                self.assertEqual(_run(params)[0:3:2], ({'messages': []}, []))


if __name__ == '__main__':
    unittest.main()
