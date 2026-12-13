"""urlscan and metadefender look up a URL whose host is an IP address (#387).

The urlscan search terms are the ones urlscan.io answered on 2026-12-13:
`domain:192.0.2.1` for a URL on that address, `page.ip:"1.1.1.1"` and `hash:<sha256>`.
"""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'


def _scan(url, ip=None):
    return {'task': {'url': url, 'time': '2026-12-12T10:00:00.000Z', 'visibility': 'public'},
            'page': {'ip': ip, 'url': url}, 'result': 'https://urlscan.io/api/v1/result/00000000-0000-0000-0000-000000000000/',
            '_id': '00000000-0000-0000-0000-000000000000'}


def _urlscan(params, scans):
    """Returns (the search terms sent, the task URLs of the scans shown, the reply as text)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.urlscan.command')
        harness._set_keys(command.settings)
        terms = []

        def get(url, headers=None, params=None, **kwargs):
            if params and 'q' in params:
                terms.append(params['q'])
                return harness._Response(200, {'results': scans})
            return harness._Response(200, {'verdicts': {'overall': {'malicious': False}}})

        command.requests.get = get
        result = command.process('@urlscan', 'soc', 'alice', list(params), [], None)
        shown = [str(field.get('value')) for section in result.get('responses', []) for record in section.get('records', [])
                 for field in record.get('fields', [])]
        text = ' '.join(m['text'] for m in result.get('messages', []))
        return terms, ' '.join(shown), text


class UrlscanTests(unittest.TestCase):
    def test_a_url_on_an_ip_address_is_searched_by_that_address(self):
        scans = [_scan('http://192.0.2.1/a.exe', '192.0.2.1'), _scan('http://other.example/?u=192.0.2.1')]
        terms, shown, _ = _urlscan(['http://192.0.2.1/a.exe'], scans)
        self.assertEqual(terms, ['domain:192.0.2.1'])
        self.assertIn('http://192.0.2.1/a.exe', shown)
        self.assertNotIn('other.example', shown)        # only the scans OF it, as for a host name

    def test_a_defanged_url_and_a_port(self):
        self.assertEqual(_urlscan(['hxxp://192[.]0[.]2[.]1:8080/a'], [])[0], ['domain:192.0.2.1'])

    def test_an_ipv6_host(self):
        self.assertEqual(_urlscan(['http://[2001:db8::1]/a'], [])[0], ['domain:2001:db8::1'])

    def test_a_bare_address_is_searched_as_the_address_pages_came_from(self):
        terms, shown, _ = _urlscan(['1.1.1.1'], [_scan('http://beehive.example/', '1.1.1.1')])
        self.assertEqual(terms, ['page.ip:"1.1.1.1"'])
        self.assertIn('http://beehive.example/', shown)

    def test_a_sha256_is_searched_as_a_file(self):
        terms, shown, _ = _urlscan([SHA256.upper()], [_scan('https://secure.eicar.example/eicar.com.txt')])
        self.assertEqual(terms, [f'hash:{SHA256}'])
        self.assertIn('eicar.com.txt', shown)

    def test_a_host_name_is_searched_as_before(self):
        self.assertEqual(_urlscan(['https://example.org/a'], [])[0], ['domain:example.org'])
        self.assertEqual(_urlscan(['example[.]org'], [])[0], ['domain:example.org'])

    def test_the_help_and_the_refusal_name_what_is_taken(self):
        _, _, text = _urlscan(['hello'], [])
        self.assertEqual(text, 'You must specify an IP address, a domain, a hostname, a URL or a SHA-256!')


class MetadefenderTests(unittest.TestCase):
    def _classify(self, value):
        with harness._isolated(REPO_ROOT):
            return importlib.import_module('commands.metadefender.command')._classify(value)

    def test_the_host_of_a_url(self):
        for typed, expected in (
                ('http://192.0.2.1/a', ('192.0.2.1', 'ip', 'IP')),
                ('http://192.0.2.1:8080/a?b=c', ('192.0.2.1', 'ip', 'IP')),
                ('hxxp://192[.]0[.]2[.]1/a', ('192.0.2.1', 'ip', 'IP')),
                ('http://[2001:db8::1]:8080/a', ('2001:db8::1', 'ip', 'IP')),
                ('https://example.com:8443/x', ('example.com', 'domain', 'domain')),
                ('https://user@example.com/x', ('example.com', 'domain', 'domain')),
                ('http://example.com/a', ('example.com', 'domain', 'domain')),
                ('192.0.2.1', ('192.0.2.1', 'ip', 'IP')),
                ('2001:db8::1', ('2001:db8::1', 'ip', 'IP')),
                ('example.com', ('example.com', 'domain', 'domain'))):
            with self.subTest(typed=typed):
                self.assertEqual(self._classify(typed), expected)

    def test_a_range_is_not_an_address_with_a_path(self):
        self.assertEqual(self._classify('192.0.2.0/24'), (None, None, None))
        self.assertEqual(self._classify('2001:db8::/32'), (None, None, None))

    def test_what_it_cannot_read_gets_an_answer(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.metadefender.command')
            harness._set_keys(command.settings)
            result = command.process('@metadefender', 'soc', 'alice', ['hello'], [], None)
            self.assertEqual(result['messages'][0]['text'],
                             'MetaDefender takes an IP address, a domain, a URL or a file hash (MD5, SHA1, SHA256).')
            self.assertEqual(wire.calls, [])


if __name__ == '__main__':
    unittest.main()
