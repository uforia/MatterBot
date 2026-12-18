"""The apivoid module on APIVoid's v2 API.

The answers here are built from the examples in APIVoid's OpenAPI reference
(https://docs.apivoid.com/openapi.json), with values reserved for documentation.
None of them was recorded from the API.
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

V2 = 'https://api.apivoid.com/v2/'
ENGINES = {'0': {'name': '0spam', 'detected': False, 'reference': 'https://0spam.example.org/', 'elapsed_ms': 0},
           '5': {'name': 'Backscatterer', 'detected': True, 'reference': 'https://backscatterer.example.org/', 'elapsed_ms': 0},
           '7': {'name': 'BitNinja', 'detected': True, 'reference': 'https://bitninja.example.com/', 'elapsed_ms': 0}}
IP = {'ip': '192.0.2.10', 'version': 'IPv4',
      'blacklists': {'engines': ENGINES, 'detections': 2, 'engines_count': 80, 'detection_rate': '3%', 'scan_time_ms': 5},
      'information': {'reverse_dns': 'scanner.example.net', 'is_eu': True, 'country_code': 'NL', 'country_name': 'Netherlands',
                      'region_name': 'North Holland', 'city_name': 'Amsterdam', 'isp': 'Example Hosting B.V.', 'asn': 'AS64496',
                      'is_bogon': False, 'is_spamhaus_drop': False, 'is_public_dns': False, 'cloud_provider': ''},
      'asn': {'asn': 'AS64496', 'asname': 'EXAMPLE-AS', 'route': '192.0.2.0/24', 'type': 'hosting'},
      'anonymity': {'is_proxy': False, 'is_vpn': False, 'is_hosting': True, 'is_tor': False},
      'risk_score': {'result': 100}, 'elapsed_ms': 98}
DOMAIN = {'host': 'example.com',
          'blacklists': {'engines': {'1': dict(ENGINES['5'], confidence='high')}, 'detections': 1, 'engines_count': 60,
                         'detection_rate': '2%'},
          'server_details': {'ip': '192.0.2.20', 'reverse_dns': 'web.example.net', 'country_code': 'US', 'country_name': 'United States',
                             'isp': 'Example ISP', 'asn': 'AS64497'},
          'category': {'is_free_hosting': False, 'is_url_shortener': True},
          'security_checks': {'is_most_abused_tld': False, 'is_domain_blacklisted': True, 'is_possible_typosquatting': True,
                              'website_popularity': 'low', 'is_domain_recent': 'yes', 'domain_creation_date': '2026-10-01',
                              'domain_age_in_days': 77},
          'risk_score': {'result': 60}}
URL = {'url': 'https://www.example.com/login.php',
       'domain_blacklist': {'engines': {}, 'detections': 0, 'engines_count': 40},
       'html_info': {'title': 'Sign in'},
       'redirection': {'found': True, 'external': True, 'url': 'https://example.org/next'},
       'file_type': {'signature': '', 'extension': 'php'},
       'server_details': {'ip': '192.0.2.30', 'hostname': '', 'country_code': 'DE', 'country_name': 'Germany', 'asn': 'AS64498'},
       'site_category': {'is_pastebin': False},
       'security_checks': {'is_phishing_heuristic': True, 'is_password_field': True, 'is_url_accessible': True,
                           'is_valid_https': True, 'http_status_code': 200},
       'risk_score': {'result': 90}}
DNS = {'host': 'example.com', 'records': {
    'a': [{'target': '192.0.2.40', 'ttl': 300}], 'aaaa': [{'target': '2001:db8::40', 'ttl': 300}],
    'mx': [{'pref': 10, 'target': 'mail.example.com', 'ttl': 300}], 'ns': [{'target': 'ns1.example.net', 'ttl': 3600}],
    'txt': [{'target': 'v=spf1 -all', 'ttl': 300}],
    'soa': [{'mname': 'ns1.example.net', 'rname': 'hostmaster.example.com', 'serial': 2026121701, 'ttl': 3600}]}}


def _run(params, status=200, body=None, key='av-key-123', quota='call-usage=1; available=499; reset=1767225600;', settings=None):
    """Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.apivoid.command')
        command.settings.APIURL['apivoid']['key'] = key
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def post(url=None, json=None, headers=None, **kwargs):
            asked.append({'url': url, 'body': json, 'headers': headers or {}, 'redirects': kwargs.get('allow_redirects'),
                          'timeout': kwargs.get('timeout')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            response = harness._Response(status, body)
            if quota:
                response.headers['X-Service-Quota'] = quota
            return response

        def get(*args, **kwargs):
            raise AssertionError('APIVoid v2 is asked with a POST')

        command.requests.post, command.requests.get = post, get
        result = command.process('@apivoid', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


def _values(section, row=0):
    return {name: value for name, value, _ in _fields(section, row)}


class RequestTests(unittest.TestCase):
    def test_v2_post_with_the_key_in_a_header(self):
        _, _, asked = _run(['iprep', '192.0.2.10'], body=IP)
        self.assertEqual(asked[0]['url'], V2 + 'ip-reputation')
        self.assertEqual(asked[0]['body'], {'ip': '192.0.2.10'})
        self.assertEqual((asked[0]['headers']['X-API-Key'], asked[0]['headers']['Content-Type'], asked[0]['redirects']),
                         ('av-key-123', 'application/json', False))

    def test_each_subcommand_and_a_bare_value(self):
        for params, service, body in (
                (['domainrep', 'hxxps://Example[.]com/x'], 'domain-reputation', {'host': 'example.com'}),
                (['urlrep', 'hxxps://www.example[.]com/login.php'], 'url-reputation', {'url': 'https://www.example.com/login.php'}),
                (['dnslookup', 'example.com'], 'dns-lookup', {'host': 'example.com', 'dns_types': 'A,AAAA,MX,NS,TXT,SOA,CAA,DMARC'}),
                (['2001:db8::1'], 'ip-reputation', {'ip': '2001:db8::1'}),
                (['example.com'], 'domain-reputation', {'host': 'example.com'}),
                (['https://www.example.com/a'], 'url-reputation', {'url': 'https://www.example.com/a'})):
            with self.subTest(params=params):
                asked = _run(params, body={})[2]
                self.assertEqual((asked[0]['url'], asked[0]['body']), (V2 + service, body))

    def test_settings(self):
        asked = _run(['domainrep', 'example.com'], body={}, settings={'INCLUDE_DOMAIN_AGE': True})[2]
        self.assertEqual(asked[0]['body'], {'host': 'example.com', 'include_domain_age': True})
        asked = _run(['dnslookup', 'example.com'], body={}, settings={'DNS_TYPES': 'A, MX;x'})[2]
        self.assertEqual(asked[0]['body']['dns_types'], 'A,MXx')
        self.assertEqual(_run(['urlrep', 'https://example.com/'], body={})[2][0]['timeout'], (10, 75))

    def test_a_v1_address_in_settings_is_replaced(self):
        with harness._isolated(REPO_ROOT):
            command = importlib.import_module('commands.apivoid.command')
            self.assertEqual(command._base({'url': 'https://endpoint.apivoid.com/'}), V2)
            self.assertEqual(command._base({'url': 'https://apivoid.example.org/v2'}), 'https://apivoid.example.org/v2/')
            self.assertEqual(command._base({'url': 'https://apivoid.example.org/endpoint.apivoid.com/'}),
                             'https://apivoid.example.org/endpoint.apivoid.com/')
            self.assertEqual(command._base({}), V2)


class ReplyTests(unittest.TestCase):
    def test_an_address(self):
        result, _, _ = _run(['iprep', '192.0.2.10'], body=IP)
        first, engines, credits = result['responses']
        self.assertEqual((first['preamble'], first['tone']), ('APIVoid IP reputation for `192.0.2.10`:', 'warning'))
        self.assertEqual(_fields(first), [
            ('IP Address', '192.0.2.10', 'ipv4-addr'), ('Risk Score', '100 / 100', None), ('Detections', '2 of 80 engines (3%)', None),
            ('Reverse DNS', 'scanner.example.net', 'domain-name'), ('Country', ':flag-nl: `Netherlands`', 'x-mb:markdown'),
            ('Place', 'Amsterdam, North Holland', None), ('ISP', 'Example Hosting B.V.', None), ('AS', 'AS64496 EXAMPLE-AS', None),
            ('Network', '192.0.2.0/24', None), ('AS Type', 'hosting', None), ('Anonymity', 'hosting', None)])
        self.assertEqual(engines['paragraph'], 'Listed by (2 of 2)')
        self.assertEqual(_fields(engines, 0), [('Engine', 'Backscatterer', None),
                                               ('Reference', 'https://backscatterer.example.org/', 'url')])
        self.assertEqual(credits, {'preamble': 'APIVoid credits: 1 used, 499 left.'})
        self.assertTrue(result['uploads'][0]['filename'].startswith('apivoid-iprep-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), IP)

    def test_an_ipv6_address_with_a_zone_is_no_valid_target(self):
        for value in ('fe80::1%`@all`', 'fe80::1%eth0'):
            with self.subTest(value=value):
                _, text, asked = _run(['iprep', value])
                self.assertEqual(asked, [])
                self.assertTrue(text.endswith('is not a valid target for the IP reputation.'), text)
                self.assertEqual(harness._escapes(text)[0], [])

    def test_notes_on_an_address(self):
        answer = dict(IP, information=dict(IP['information'], is_spamhaus_drop=True, cloud_provider='Example Cloud'),
                      anonymity={'is_tor': True, 'is_vpn': 'yes'}, blacklists={'detections': 0, 'engines_count': 80})
        result, _, _ = _run(['iprep', '192.0.2.10'], body=answer, quota=None)
        values = _values(result['responses'][0])
        self.assertEqual((values['Anonymity'], values['Notes']), ('Tor', 'Spamhaus DROP, cloud: Example Cloud'))
        self.assertEqual((len(result['responses']), result['responses'][0].get('tone')), (1, None))

    def test_a_domain(self):
        result, _, _ = _run(['domainrep', 'example.com'], body=DOMAIN)
        first, engines, _ = result['responses']
        self.assertEqual(_values(first), {
            'Domain': 'example.com', 'Risk Score': '60 / 100', 'Detections': '1 of 60 engines (2%)', 'IP Address': '192.0.2.20',
            'Reverse DNS': 'web.example.net', 'Country': ':flag-us: `United States`', 'ISP': 'Example ISP', 'AS': 'AS64497',
            'Category': 'URL shortener', 'Checks': 'possible typosquatting', 'Popularity': 'low', 'Registered': '2026-10-01 (77 days ago)'})
        self.assertEqual(_fields(engines, 0), [('Engine', 'Backscatterer', None), ('Confidence', 'high', None),
                                               ('Reference', 'https://backscatterer.example.org/', 'url')])

    def test_a_url(self):
        result, _, _ = _run(['urlrep', 'https://www.example.com/login.php'], body=URL)
        self.assertEqual(len(result['responses']), 2)
        first = result['responses'][0]
        self.assertNotIn('tone', first)
        self.assertEqual(_fields(first), [
            ('URL', 'https://www.example.com/login.php', 'url'), ('Risk Score', '90 / 100', None), ('Detections', '0 of 40 engines', None),
            ('HTTP Status', '200', None), ('Title', 'Sign in', None), ('Redirects To', 'https://example.org/next', 'url'),
            ('File Type', 'php', None), ('IP Address', '192.0.2.30', 'ipv4-addr'), ('Country', ':flag-de: `Germany`', 'x-mb:markdown'),
            ('AS', 'AS64498', None), ('Checks', 'phishing heuristic, password field', None)])
        answer = dict(URL, redirection={'found': True, 'url': 'javascript:alert(1)'})
        self.assertNotIn('Redirects To', _values(_run(['urlrep', 'https://www.example.com/login.php'], body=answer)[0]['responses'][0]))

    def test_dns_records(self):
        result, _, _ = _run(['dnslookup', 'example.com'], body=DNS)
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['paragraph'], section['render']),
                         ('APIVoid DNS lookup for `example.com`:', 'Records (6 of 6)', 'table'))
        self.assertEqual([_fields(section, row) for row in range(6)], [
            [('Type', 'A', None), ('Value', '192.0.2.40', 'ipv4-addr'), ('TTL', '300', None)],
            [('Type', 'AAAA', None), ('Value', '2001:db8::40', 'ipv6-addr'), ('TTL', '300', None)],
            [('Type', 'MX', None), ('Value', '10 mail.example.com', None), ('TTL', '300', None)],
            [('Type', 'NS', None), ('Value', 'ns1.example.net', 'domain-name'), ('TTL', '3600', None)],
            [('Type', 'TXT', None), ('Value', 'v=spf1 -all', None), ('TTL', '300', None)],
            [('Type', 'SOA', None), ('Value', 'ns1.example.net hostmaster.example.com 2026121701', None), ('TTL', '3600', None)]])
        _, text, _ = _run(['dnslookup', 'example.com'], body={'host': 'example.com', 'records': {}})
        self.assertEqual(text, 'APIVoid has no DNS records for `example.com`.')

    def test_the_limits(self):
        engines = {str(n): {'name': 'E%d' % n, 'detected': True, 'reference': 'x'} for n in range(15)}
        answer = dict(IP, blacklists={'engines': engines, 'detections': 15, 'engines_count': 80})
        engines = _run(['iprep', '192.0.2.10'], body=answer)[0]['responses'][1]
        self.assertEqual((engines['paragraph'], engines['raw_markdown']), ('Listed by (10 of 15)', '_The JSON file has the rest._'))
        answer = {'records': {'txt': [{'target': 't%d' % n, 'ttl': 1} for n in range(30)]}}
        section = _run(['dnslookup', 'example.com'], body=answer, settings={'MAX_RECORDS': 5})[0]['responses'][0]
        self.assertEqual((section['paragraph'], len(section['records'])), ('Records (5 of 30)', 5))


class InputTests(unittest.TestCase):
    def test_usage_bad_input_and_no_key(self):
        usage = ('Usage: `@apivoid <subcommand> <target>`, or a bare address, domain or URL. '
                 'Subcommands: `iprep`, `domainrep`, `urlrep`, `dnslookup`.')
        for params, key, expected in (
                ([], 'k', usage),
                (['what`ever', 'x'], 'k', 'APIVoid: unknown subcommand `what ever`. ' + usage),
                (['iprep'], 'k', 'Usage: `@apivoid iprep <target>` (IP reputation).'),
                (['iprep', 'example.com'], 'k', 'APIVoid: `example.com` is not a valid target for the IP reputation.'),
                (['urlrep', 'ftp://x`y'], 'k', 'APIVoid: `ftp://x y` is not a valid target for the URL reputation.'),
                (['iprep', '192.0.2.10'], '<your-apivoid-api-key-here>',
                 'APIVoid is not configured. Set `key` in `settings.py` (https://www.apivoid.com/).')):
            with self.subTest(params=params):
                _, text, asked = _run(params, key=key)
                self.assertEqual((text, asked), (expected, []))


class FailureTests(unittest.TestCase):
    def test_what_apivoid_says_is_wrong(self):
        for status, body, expected in (
                (401, {'error': 'API key is not valid'},
                 'APIVoid refused the key: `API key is not valid`. A v1 key does not work with v2: see https://docs.apivoid.com/migrate-to-v2/.'),
                (402, {'error': 'Not enough credits.'}, 'APIVoid says the credits are used up: `Not enough credits`.'),
                (429, {}, 'APIVoid says the rate limit is reached.'),
                (500, ValueError('html'), 'APIVoid answered with HTTP 500.'),
                (200, ['x'], 'APIVoid answered with something that is not a JSON object.')):
            with self.subTest(status=status):
                result, text, _ = _run(['iprep', '192.0.2.10'], status=status, body=body)
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)

    def test_a_failed_request_gets_a_reply(self):
        _, text, _ = _run(['iprep', '192.0.2.10'], body=ConnectionError('av-key-123 refused'))
        self.assertEqual(text, 'The APIVoid lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
