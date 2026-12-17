"""The leakix module on the LeakIX API.

The answers here are built in the shapes github.com/LeakIX/LeakIXClient-Python
reads ({"Services": [...], "Leaks": [...]} of l9events, github.com/LeakIX/l9format,
and the subdomain list), with values reserved for documentation. None of them
was recorded from the API.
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

BASE = 'https://leakix.net/'
NETWORK = {'organization_name': 'Example Hosting B.V.', 'asn': 64496, 'network': '192.0.2.0/24'}
GEOIP = {'country_iso_code': 'NL', 'country_name': 'Netherlands', 'city_name': 'Haarlem'}
SSH = {'event_type': 'service', 'event_source': 'SSHOpenPlugin', 'ip': '192.0.2.10', 'host': '192.0.2.10', 'reverse': 'host-10.example.net',
       'port': '22', 'protocol': 'ssh', 'summary': 'SSH-2.0-OpenSSH_8.2p1', 'time': '2026-11-02T10:00:00Z',
       'service': {'software': {'name': 'OpenSSH', 'version': '8.2p1'}}, 'tags': ['ssh'], 'network': NETWORK, 'geoip': GEOIP}
WEB = {'event_type': 'service', 'event_source': 'HttpPlugin', 'ip': '192.0.2.10', 'host': 'www.example.com', 'reverse': 'host-10.example.net',
       'port': '443', 'protocol': 'https', 'summary': 'HTTP/1.1 200 OK', 'time': '0001-01-01T00:00:00Z', 'ssl': {'enabled': True, 'version': 'TLSv1.3'},
       'http': {'title': 'Example Home', 'status': 200}, 'tags': ['ssh', 'web'], 'network': NETWORK, 'geoip': GEOIP}
DOTENV = {'event_type': 'leak', 'event_source': 'DotEnvConfigPlugin', 'ip': '192.0.2.10', 'host': 'www.example.com', 'port': '443',
          'protocol': 'https', 'summary': 'GET /.env DB_PASSWORD=…', 'time': '2026-11-03T10:00:00Z',
          'leak': {'stage': 'open', 'type': 'configuration', 'severity': 'medium'}}
GIT = dict(DOTENV, event_source='GitConfigHttpPlugin', summary='[core] repositoryformatversion = 0',
           leak={'type': 'source', 'severity': 'high'})
HOST = {'Services': [WEB, SSH], 'Leaks': [DOTENV, GIT, dict(GIT, time='2026-11-04T10:00:00Z')]}
SUBDOMAINS = [{'subdomain': 'www.example.com', 'distinct_ips': 2, 'last_seen': '2026-12-01T00:00:00Z'},
              {'subdomain': 'mail.example.com', 'distinct_ips': 1, 'last_seen': '2026-11-01T00:00:00Z'}]


def _run(params, answers=None, keys=('lx-key-123',), settings=None):
    """`answers` maps a request path to (status, body). Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.leakix.command')
        command.settings.APIURL['leakix']['key'] = list(keys) if isinstance(keys, tuple) else keys
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url=None, headers=None, **kwargs):
            asked.append({'url': url, 'headers': headers or {}, 'redirects': kwargs.get('allow_redirects')})
            status, body = (answers or {}).get(url[len(BASE):], (404, None))
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, body)

        command.requests.get = get
        result = command.process('@leakix', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


def _values(section, row=0):
    return {name: value for name, value, _ in _fields(section, row)}


class HostTests(unittest.TestCase):
    def test_an_address(self):
        result, _, asked = _run(['192.0.2.10'], {'host/192.0.2.10': (200, HOST)})
        self.assertEqual([(a['url'], a['headers']['api-key'], a['redirects']) for a in asked], [(BASE + 'host/192.0.2.10', 'lx-key-123', False)])
        first, services, leaks = result['responses']
        self.assertEqual((first['preamble'], first['tone']), ('LeakIX knows 2 service(s) and 3 leak(s) for `192.0.2.10`:', 'danger'))
        self.assertEqual(_fields(first), [
            ('IP Address', '192.0.2.10', 'ipv4-addr'), ('Reverse DNS', 'host-10.example.net', 'domain-name'),
            ('Organization', 'Example Hosting B.V.', None), ('ASN', 'AS64496', None), ('Network', '192.0.2.0/24', None),
            ('Country', ':flag-nl: `Netherlands`', 'x-mb:markdown'), ('Tags', 'ssh, web', None)])
        self.assertEqual(services['paragraph'], 'Services (2 of 2)')
        self.assertEqual(_fields(services, 0), [
            ('Host', '192.0.2.10', 'ipv4-addr'), ('IP Address', '192.0.2.10', 'ipv4-addr'), ('Port', '22', None), ('Protocol', 'SSH', None),
            ('Software', 'OpenSSH 8.2p1', None), ('Summary', 'SSH-2.0-OpenSSH_8.2p1', None), ('Seen', '2026-11-02T10:00:00Z', None)])
        self.assertEqual(_values(services, 1), {'Host': 'www.example.com', 'IP Address': '192.0.2.10', 'Port': '443', 'Protocol': 'HTTPS (TLSv1.3)',
                                                'Software': '-', 'Summary': 'Example Home', 'Seen': '-'})
        self.assertEqual(leaks['paragraph'], 'Leaks (2 of 2), the most severe first')
        self.assertEqual(_fields(leaks, 0), [
            ('Severity', 'High', None), ('Plugin', 'GitConfigHttpPlugin', None), ('Host', 'www.example.com', 'domain-name'),
            ('IP Address', '192.0.2.10', 'ipv4-addr'), ('Port', '443', None), ('Type', 'source', None),
            ('Summary', '[core] repositoryformatversion = 0', None), ('Seen', '2026-11-03T10:00:00Z', None)])
        self.assertEqual(_values(leaks, 1)['Plugin'], 'DotEnvConfigPlugin')
        self.assertTrue(result['uploads'][0]['filename'].startswith('leakix-host-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), HOST)

    def test_tone_follows_the_worst_leak(self):
        for leaks, tone in (([DOTENV], 'warning'), ([dict(DOTENV, leak={'severity': 'low'})], None), ([], None),
                            ([dict(DOTENV, leak={'severity': 'CRITICAL'})], 'danger')):
            with self.subTest(leaks=leaks):
                first = _run(['192.0.2.10'], {'host/192.0.2.10': (200, {'Services': [SSH], 'Leaks': leaks})})[0]['responses'][0]
                self.assertEqual(first.get('tone'), tone)

    def test_a_severity_l9format_does_not_name(self):
        answer = {'Services': [], 'Leaks': [dict(DOTENV, leak={'severity': 'urgent', 'type': 'configuration'})]}
        first, leaks = _run(['192.0.2.10'], {'host/192.0.2.10': (200, answer)})[0]['responses']
        self.assertEqual((first.get('tone'), _values(leaks)['Severity']), (None, '-'))

    def test_an_older_answer_with_grouped_leaks(self):
        answer = {'Services': None, 'Leaks': [{'events': [DOTENV, 'x']}, 'y']}
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10': (200, answer)})
        first, leaks = result['responses']
        self.assertEqual(first['preamble'], 'LeakIX knows 0 service(s) and 1 leak(s) for `192.0.2.10`:')
        self.assertEqual(_values(leaks)['Plugin'], 'DotEnvConfigPlugin')

    def test_input(self):
        # An IPv6 address goes with its colons encoded, as main sends it.
        for params, path in ((['192[.]0.2.10:8080'], 'host/192.0.2.10'), (['[2001:DB8::1]:443'], 'host/2001%3Adb8%3A%3A1'),
                             (['2001:db8::1'], 'host/2001%3Adb8%3A%3A1'), (['hxxps://WWW.Example[.]com:8443/a?b'], 'domain/www.example.com')):
            with self.subTest(params=params):
                _, _, asked = _run(params)
                self.assertEqual(asked[0]['url'], BASE + path)

    def test_the_limits(self):
        answer = {'Services': [dict(SSH, port=str(port)) for port in range(30, 0, -1)],
                  'Leaks': [dict(DOTENV, event_source='P%d' % n) for n in range(12)]}
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10': (200, answer)})
        _, services, leaks = result['responses']
        self.assertEqual((services['paragraph'], services['raw_markdown'], _values(services)['Port']),
                         ('Services (10 of 30)', '_The JSON file has the rest._', '1'))
        self.assertEqual((leaks['paragraph'], leaks['raw_markdown']), ('Leaks (10 of 12), the most severe first', '_The JSON file has the rest._'))
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10': (200, answer)}, settings={'MAX_ROWS': 40, 'LEAKLIMIT': 2})
        self.assertEqual([len(section['records']) for section in result['responses'][1:]], [30, 2])

    def test_nothing_known_stays_silent(self):
        for status, body in ((404, None), (204, None), (200, {'Services': [], 'Leaks': None}), (200, ['x']), (200, 'Invalid API key')):
            with self.subTest(status=status, body=body):
                result, text, _ = _run(['192.0.2.10'], {'host/192.0.2.10': (status, body)})
                self.assertEqual((result, text), ({'messages': []}, ''))


class DomainTests(unittest.TestCase):
    def test_a_domain_asks_for_its_record_and_subdomains(self):
        result, _, asked = _run(['example.com'], {'domain/example.com': (200, HOST), 'api/subdomains/example.com': (200, SUBDOMAINS)})
        self.assertEqual([a['url'] for a in asked], [BASE + 'domain/example.com', BASE + 'api/subdomains/example.com'])
        first, _, _, subdomains = result['responses']
        self.assertEqual(_fields(first)[:3], [('Domain', 'example.com', 'domain-name'), ('IP Address', '192.0.2.10', 'ipv4-addr'),
                                              ('Reverse DNS', 'host-10.example.net', 'domain-name')])
        self.assertEqual(subdomains['paragraph'], 'Subdomains (2 of 2)')
        self.assertEqual(_fields(subdomains, 0), [('Subdomain', 'www.example.com', 'domain-name'), ('Distinct IPs', '2', None),
                                                  ('Last Seen', '2026-12-01T00:00:00Z', None)])
        self.assertEqual([upload['filename'].split('-')[1] for upload in result['uploads']], ['domain', 'subdomains'])

    def test_subdomains_only(self):
        result, _, _ = _run(['example.com'], {'api/subdomains/example.com': (200, SUBDOMAINS)})
        self.assertEqual(result['responses'][0], {'preamble': 'LeakIX knows no service or leak for `example.com`:'})
        self.assertEqual(result['responses'][1]['paragraph'], 'Subdomains (2 of 2)')

    def test_refused_subdomains_after_a_record(self):
        result, _, _ = _run(['example.com'], {'domain/example.com': (200, HOST), 'api/subdomains/example.com': (429, {'message': 'Slow down'})})
        self.assertEqual(result['responses'][-1], {'preamble': 'The subdomains were not read. LeakIX is rate-limiting this key (HTTP 429): `Slow down`'})

    def test_nothing_known_stays_silent(self):
        for subdomains in ([], 'Invalid API key', {'x': 1}):
            with self.subTest(subdomains=subdomains):
                _, text, asked = _run(['example.com'], {'domain/example.com': (200, 'Invalid API key'),
                                                        'api/subdomains/example.com': (200, subdomains)})
                self.assertEqual((text, len(asked)), ('', 2))


class InputTests(unittest.TestCase):
    def test_usage_bad_input_and_no_key(self):
        for params, keys, expected in (
                ([], ('k',), 'LeakIX: give an IP address, a domain or a URL, as `@leakix <IP|domain|URL>`.'),
                (['not_a`host'], ('k',), 'LeakIX: `not_a host` is not an IP address, a domain or a URL.'),
                (['fe80::1%eth0'], ('k',), 'LeakIX: `fe80::1%eth0` is not an IP address, a domain or a URL.'),
                (['192.0.2.10'], ('<your-api-key>',), 'LeakIX is not configured. Set `key` in `settings.py` (https://leakix.net/).'),
                (['192.0.2.10'], '', 'LeakIX is not configured. Set `key` in `settings.py` (https://leakix.net/).')):
            with self.subTest(params=params, keys=keys):
                _, text, asked = _run(params, keys=keys)
                self.assertEqual((text, asked), (expected, []))

    def test_one_key_as_text(self):
        _, _, asked = _run(['192.0.2.10'], keys='lx-key-456')
        self.assertEqual(asked[0]['headers']['api-key'], 'lx-key-456')


class FailureTests(unittest.TestCase):
    def test_what_leakix_says_is_wrong(self):
        for status, body, expected in (
                (401, {'message': 'Your API key is incompatible with API v2. Please regenerate it.'},
                 'LeakIX refused the API key (HTTP 401): `Your API key is incompatible with API v2. Please regenerate it.`'),
                (429, {}, 'LeakIX is rate-limiting this key (HTTP 429).'),
                (500, ValueError('html'), 'LeakIX did not answer the lookup (HTTP 500).'),
                (200, ValueError('not json'), 'LeakIX answered with something that is not JSON.')):
            with self.subTest(status=status):
                result, text, _ = _run(['192.0.2.10'], {'host/192.0.2.10': (status, body)})
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)

    def test_a_domain_refused_at_once_asks_no_more(self):
        _, text, asked = _run(['example.com'], {'domain/example.com': (403, {'error': 'Forbidden'})})
        self.assertEqual((text, len(asked)), ('LeakIX refused the API key (HTTP 403): `Forbidden`', 1))

    def test_a_failed_request_gets_a_reply(self):
        _, text, _ = _run(['192.0.2.10'], {'host/192.0.2.10': (200, ConnectionError('lx-key-123 refused'))})
        self.assertEqual(text, 'The LeakIX lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
