"""The netlas module on the Netlas API.

The answers here are built from the examples and schemas of the Netlas API
reference (docs.netlas.io/api-reference, the OpenAPI document it embeds), with
values reserved for documentation. None of them was recorded from the API.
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

BASE = 'https://app.netlas.io/api/'
HOST_IP = {
    'type': 'ip', 'ip': '192.0.2.10', 'ptr': ['host-10.example.net'],
    'geo': {'continent': 'Europe', 'country': 'NL', 'tz': 'Europe/Amsterdam'},
    'privacy': {'vpn': True, 'proxy': False, 'tor': True},
    'organization': 'Example Hosting B.V.', 'domains': ['example.org', 'www.example.org'], 'domains_count': 14,
    'whois': {'abuse': 'abuse@example.net', 'ip': {'gte': '192.0.2.0', 'lte': '192.0.2.255'},
              'net': {'country': 'NL', 'range': '192.0.2.0 - 192.0.2.255', 'name': 'EXAMPLE-NET', 'cidr': ['192.0.2.0/24'],
                      'organization': 'Example Hosting B.V.'},
              'asn': {'number': ['64496'], 'name': 'EXAMPLE-AS', 'country': 'NL', 'cidr': '192.0.2.0/24'}},
    'ports': [{'protocol': 'https', 'prot4': 'tcp', 'port': 443, 'prot7': 'http'},
              {'protocol': 'ssh', 'prot4': 'tcp', 'port': 22, 'prot7': 'ssh'}],
    'software': [{'tag': [{'name': 'nginx', 'fullname': 'Nginx', 'category': ['Web servers']}], 'uri': 'https://example.org/'},
                 {'tag': [{'name': 'nginx', 'fullname': 'Nginx'}, {'name': 'php'}], 'uri': 'https://example.org/a'}],
    'ioc': [{'lseen': '2026-11-02T00:00Z', 'fseen': '2026-10-01T00:00Z', 'domain': 'bad.example.com',
             'url': 'https://bad.example.com/a.php', 'tags': ['malware', 'c2']},
            {'lseen': '2026-11-03T00:00Z', 'fseen': '2026-11-03T00:00Z', 'tags': ['phishing']}],
}
HOST_DOMAIN = {
    'type': 'domain', 'domain': 'example.com', 'related_domains': ['www.example.com', 'mail.example.com'],
    'related_domains_count': 2,
    'dns': {'a': ['192.0.2.20'], 'aaaa': ['2001:db8::20'], 'ns': ['a.iana-servers.net'], 'txt': ['v=spf1 -all']},
    'whois': {'domain': 'example.com', 'created_date': '1992-01-01T00:00:00.000Z', 'expiration_date': '2027-08-13T04:00:00Z',
              'registrar': {'name': 'Example Registrar, Inc.'}},
    'ports': [{'protocol': 'https', 'prot4': 'tcp', 'port': 443}],
}
WHOIS_IP = {'items': [
    {'data': {'ip': {'gte': '192.0.0.0', 'lte': '192.0.255.255'}, 'net': {'name': 'WIDE-NET', 'organization': 'Example RIR'}}},
    {'data': {'abuse': 'abuse@example.net', 'ip': {'gte': '192.0.2.0', 'lte': '192.0.2.255'},
              'net': {'country': 'NL', 'range': '192.0.2.0 - 192.0.2.255', 'handle': 'NET-192-0-2-0-1', 'name': 'EXAMPLE-NET',
                      'cidr': ['192.0.2.0/24'], 'organization': 'Example Hosting B.V.', 'description': 'Hosting in Haarlem',
                      'created': '2013-07-12', 'updated': '2013-08-09',
                      'contacts': {'emails': ['noc@example.net', 'abuse@example.net'], 'phones': ['+31-20-0000000']}},
              'asn': {'number': ['64496'], 'name': 'EXAMPLE-AS'}}},
]}
WHOIS_DOMAIN = {'items': [{'data': {
    'domain': 'example.com', 'registrar': {'name': 'Example Registrar, Inc.'},
    'registrant': {'organization': 'Example Holdings', 'country': 'US'},
    'created_date': '1995-08-14T04:00:00Z', 'updated_date': '2026-08-14T07:01:44Z', 'expiration_date': '2027-08-13T04:00:00Z',
    'name_servers': ['a.iana-servers.net', 'b.iana-servers.net'], 'status': ['clientDeleteProhibited', 'clientTransferProhibited'],
    'dnssec': True,
}}]}


def _run(params, answers=None, key='nl-key-123'):
    """`answers` maps a request path (after the API address) to (status, body). Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.netlas.command')
        command.settings.APIURL['netlas'].update({'url': BASE, 'key': key})
        asked = []

        def get(url=None, params=None, headers=None, **kwargs):
            asked.append({'url': url, 'params': params, 'headers': headers or {}, 'redirects': kwargs.get('allow_redirects')})
            status, body = (answers or {}).get(url[len(BASE):], (404, {'detail': 'Not found.'}))
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, body)

        command.requests.get = get
        result = command.process('@netlas', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


def _values(section, row=0):
    return {name: value for name, value, _ in _fields(section, row)}


class HostTests(unittest.TestCase):
    def test_an_address_is_looked_up_in_the_path_with_a_bearer_key(self):
        result, _, asked = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, HOST_IP)})
        self.assertEqual([(a['url'], a['params']) for a in asked], [(BASE + 'host/192.0.2.10/', None)])
        self.assertEqual(asked[0]['headers']['Authorization'], 'Bearer nl-key-123')
        self.assertNotIn('X-API-Key', asked[0]['headers'])
        self.assertIs(asked[0]['redirects'], False)
        first = result['responses'][0]
        self.assertEqual(first['preamble'], 'Netlas host record for `192.0.2.10`:')
        self.assertEqual(_fields(first), [
            ('IP Address', '192.0.2.10', 'ipv4-addr'), ('PTR', 'host-10.example.net', 'domain-name'),
            ('Organization', 'Example Hosting B.V.', None), ('Country', ':flag-nl: `NL`', 'x-mb:markdown'),
            ('ASN', 'AS64496', None), ('AS Name', 'EXAMPLE-AS', None), ('Network', '192.0.2.0/24', None),
            ('Net Name', 'EXAMPLE-NET', None), ('Abuse', 'abuse@example.net', None), ('Anonymity', 'Tor exit node, VPN', None),
            ('Domain', 'example.org', 'domain-name'), ('Domain', 'www.example.org', 'domain-name'), ('Domains', '14 in all', None),
            ('Software', 'Nginx, php', None)])
        self.assertTrue(result['uploads'][0]['filename'].startswith('netlas-host-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), HOST_IP)

    def test_ports_are_a_table_by_port_number(self):
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, HOST_IP)})
        ports = result['responses'][1]
        self.assertEqual((ports['paragraph'], ports['render']), ('Ports (2 of 2)', 'table'))
        self.assertEqual([_values(ports, row) for row in range(2)], [
            {'Port': '22', 'Transport': 'tcp', 'Protocol': 'ssh'}, {'Port': '443', 'Transport': 'tcp', 'Protocol': 'https'}])
        self.assertNotIn('raw_markdown', ports)

    def test_indicators_of_compromise_are_a_table_and_make_the_record_danger(self):
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, HOST_IP)})
        self.assertEqual(result['responses'][0]['tone'], 'danger')
        iocs = result['responses'][2]
        self.assertEqual(iocs['paragraph'], 'Indicators of compromise (2 of 2)')
        self.assertEqual(_fields(iocs, 0), [
            ('First Seen', '2026-10-01T00:00Z', None), ('Last Seen', '2026-11-02T00:00Z', None),
            ('Domain', 'bad.example.com', 'domain-name'), ('URL', 'https://bad.example.com/a.php', 'url'), ('Tags', 'malware, c2', None)])
        self.assertEqual(_values(iocs, 1), {'First Seen': '2026-11-03T00:00Z', 'Last Seen': '2026-11-03T00:00Z', 'Domain': '-',
                                            'URL': '-', 'Tags': 'phishing'})

    def test_only_a_label_that_is_true_is_shown(self):
        answer = dict(HOST_IP, privacy={'vpn': 'false', 'tor': 1, 'proxy': True})
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, answer)})
        self.assertEqual(_values(result['responses'][0])['Anonymity'], 'Proxy')

    def test_a_host_without_indicators_has_no_tone_and_no_table(self):
        answer = dict(HOST_IP, ioc=[])
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, answer)})
        self.assertNotIn('tone', result['responses'][0])
        self.assertEqual(len(result['responses']), 2)

    def test_a_domain(self):
        result, _, asked = _run(['example.com'], {'host/example.com/': (200, HOST_DOMAIN)})
        self.assertEqual(asked[0]['url'], BASE + 'host/example.com/')
        self.assertEqual(_fields(result['responses'][0]), [
            ('Domain', 'example.com', 'domain-name'), ('A', '192.0.2.20', 'ipv4-addr'), ('AAAA', '2001:db8::20', 'ipv6-addr'),
            ('NS', 'a.iana-servers.net', 'domain-name'), ('Registrar', 'Example Registrar, Inc.', None),
            ('Created', '1992-01-01T00:00:00.000Z', None), ('Expires', '2027-08-13T04:00:00Z', None),
            ('Related Domain', 'www.example.com', 'domain-name'), ('Related Domain', 'mail.example.com', 'domain-name')])
        self.assertEqual(_values(result['responses'][1]), {'Port': '443', 'Transport': 'tcp', 'Protocol': 'https'})

    def test_host_by_name_ipv6_and_defanged_input(self):
        for params, path in ((['host', '192.0.2.10'], 'host/192.0.2.10/'), (['2001:DB8::1'], 'host/2001:db8::1/'),
                             (['hxxps://Example[.]com/a/b'], 'host/example.com/'), (['192[.]0.2.10'], 'host/192.0.2.10/')):
            with self.subTest(params=params):
                _, _, asked = _run(params, {path: (200, {'type': 'ip'})})
                self.assertEqual(asked[0]['url'], BASE + path)

    def test_an_older_answer_with_port_numbers_only(self):
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, {'ip': '192.0.2.10', 'ports': [8080, 22, True, None]})})
        self.assertEqual([_values(result['responses'][1], row)['Port'] for row in range(3)], ['-', '22', '8080'])

    def test_the_limits(self):
        answer = {'ip': '192.0.2.10', 'ports': [{'port': port} for port in range(30, 0, -1)],
                  'domains': ['n%d.example.org' % n for n in range(12)], 'domains_count': 12,
                  'ioc': [{'tags': ['t%d' % n]} for n in range(12)]}
        with harness._isolated(REPO_ROOT):
            command = importlib.import_module('commands.netlas.command')
            defaults = (command.settings.MAX_PORTS, command.settings.MAX_DOMAINS)
        self.assertEqual(defaults, (20, 15))
        result, _, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, answer)})
        fields, ports, iocs = _fields(result['responses'][0]), result['responses'][1], result['responses'][2]
        self.assertEqual(len([f for f in fields if f[0] == 'Domain']), 12)
        self.assertNotIn('Domains', [f[0] for f in fields])
        self.assertEqual((ports['paragraph'], len(ports['records']), ports['raw_markdown']),
                         ('Ports (20 of 30)', 20, '_The JSON file has the rest._'))
        self.assertEqual((iocs['paragraph'], len(iocs['records']), iocs['raw_markdown']),
                         ('Indicators of compromise (10 of 12)', 10, '_The JSON file has the rest._'))

    def test_no_record(self):
        result, text, _ = _run(['192.0.2.10'])
        self.assertEqual(text, 'Netlas has no record for `192.0.2.10`.')
        self.assertNotIn('uploads', result)


class WhoisTests(unittest.TestCase):
    def test_an_address_searches_ip_whois_for_the_fields_shown_and_takes_the_narrowest_network(self):
        result, _, asked = _run(['whois', '192.0.2.10'], {'whois_ip/': (200, WHOIS_IP)})
        self.assertEqual(asked[0]['url'], BASE + 'whois_ip/')
        self.assertEqual(asked[0]['params'], {'q': 'ip:"192.0.2.10"', 'fields': 'ip,abuse,net,asn', 'source_type': 'include'})
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Netlas WHOIS for `192.0.2.10`, the narrowest of 2 networks:')
        self.assertEqual(_fields(section), [
            ('Range', '192.0.2.0 - 192.0.2.255', None), ('Network', '192.0.2.0/24', None), ('Net Name', 'EXAMPLE-NET', None),
            ('Organization', 'Example Hosting B.V.', None), ('Description', 'Hosting in Haarlem', None),
            ('Country', ':flag-nl: `NL`', 'x-mb:markdown'), ('Handle', 'NET-192-0-2-0-1', None), ('Created', '2013-07-12', None),
            ('Updated', '2013-08-09', None), ('ASN', 'AS64496', None), ('AS Name', 'EXAMPLE-AS', None),
            ('Abuse', 'abuse@example.net', None), ('Contact Email', 'noc@example.net', None), ('Contact Email', 'abuse@example.net', None)])
        self.assertTrue(result['uploads'][0]['filename'].startswith('netlas-whois-'))

    def test_one_network_has_no_count_and_a_network_without_a_range_still_counts(self):
        result, _, _ = _run(['whois', '192.0.2.10'], {'whois_ip/': (200, {'items': WHOIS_IP['items'][1:]})})
        self.assertEqual(result['responses'][0]['preamble'], 'Netlas WHOIS for `192.0.2.10`:')
        sized = {'items': [{'data': {'net': {'name': 'BIG', 'net_size': 65535}}}, {'data': {'net': {'name': 'SMALL', 'net_size': 255}}},
                           {'data': {'net': {'name': 'UNKNOWN'}}}]}
        result, _, _ = _run(['whois', '192.0.2.10'], {'whois_ip/': (200, sized)})
        self.assertEqual(_values(result['responses'][0])['Net Name'], 'SMALL')

    def test_a_description_equal_to_the_organization_is_not_repeated(self):
        answer = {'items': [{'data': {'net': {'description': 'Example Hosting B.V.'}}}]}
        result, _, _ = _run(['whois', '192.0.2.10'], {'whois_ip/': (200, answer)})
        self.assertEqual(_fields(result['responses'][0]), [('Organization', 'Example Hosting B.V.', None)])

    def test_a_domain_searches_domain_whois(self):
        result, _, asked = _run(['whois', 'Example.COM'], {'whois_domains/': (200, WHOIS_DOMAIN)})
        self.assertEqual(asked[0]['url'], BASE + 'whois_domains/')
        self.assertEqual(asked[0]['params']['q'], 'domain:"example.com"')
        self.assertEqual(asked[0]['params']['fields'],
                         'domain,registrar,registrant,created_date,updated_date,expiration_date,name_servers,status,dnssec')
        self.assertEqual(_fields(result['responses'][0]), [
            ('Domain', 'example.com', 'domain-name'), ('Registrar', 'Example Registrar, Inc.', None),
            ('Registrant', 'Example Holdings', None), ('Registrant Country', ':flag-us: `US`', 'x-mb:markdown'),
            ('Created', '1995-08-14T04:00:00Z', None), ('Updated', '2026-08-14T07:01:44Z', None),
            ('Expires', '2027-08-13T04:00:00Z', None), ('Name Server', 'a.iana-servers.net', 'domain-name'),
            ('Name Server', 'b.iana-servers.net', 'domain-name'), ('Status', 'clientDeleteProhibited, clientTransferProhibited', None),
            ('DNSSEC', 'yes', None)])

    def test_an_ipv6_address_is_quoted_in_the_query(self):
        _, _, asked = _run(['whois', '2001:db8::1'], {'whois_ip/': (200, {'items': []})})
        self.assertEqual(asked[0]['params']['q'], 'ip:"2001:db8::1"')

    def test_no_whois_record(self):
        for answer in ({'items': []}, {'items': [{'data': {}}, 'x']}, {}):
            with self.subTest(answer=answer):
                _, text, _ = _run(['whois', 'example.com'], {'whois_domains/': (200, answer)})
                self.assertEqual(text, 'Netlas has no WHOIS record for `example.com`.')


class InputTests(unittest.TestCase):
    def test_usage_and_bad_input(self):
        for params, expected in (([], 'Netlas: give an IP address or a domain, as `@netlas [host|whois] <IP|domain>`.'),
                                 (['whois'], 'Netlas: give an IP address or a domain, as `@netlas [host|whois] <IP|domain>`.'),
                                 (['whois', 'not_a`name'], 'Netlas: `not_a name` is not an IP address or a domain.'),
                                 (['host', 'x'], 'Netlas: `x` is not an IP address or a domain.'),
                                 (['whois', 'whois'], 'Netlas: `whois` is not an IP address or a domain.')):
            with self.subTest(params=params):
                _, text, asked = _run(params)
                self.assertEqual((text, asked), (expected, []))

    def test_a_bare_word_that_is_no_address_or_domain_is_silent(self):
        result, _, asked = _run(['d41d8cd98f00b204e9800998ecf8427e'])
        self.assertEqual((result, asked), ({'messages': []}, []))

    def test_an_ipv6_address_with_a_zone_is_no_target(self):
        result, _, asked = _run(['fe80::1%`@all`'])
        self.assertEqual((result, asked), ({'messages': []}, []))
        _, text, asked = _run(['host', 'fe80::1%eth0'])
        self.assertEqual((text, asked), ('Netlas: `fe80::1%eth0` is not an IP address or a domain.', []))

    def test_not_configured(self):
        for key in ('', '<your-netlas-api-key-here>'):
            with self.subTest(key=key):
                _, text, asked = _run(['192.0.2.10'], key=key)
                self.assertEqual(text, 'Netlas is not configured. Set `key` in `settings.py` (free tier at https://netlas.io/).')
                self.assertEqual(asked, [])


class FailureTests(unittest.TestCase):
    def test_what_netlas_says_is_wrong(self):
        for status, body, expected in (
                (401, {'detail': 'Invalid API key.'}, 'Netlas refused the key: `Invalid API key`. Check `key` in `settings.py`.'),
                (402, {'type': 'not_enough_netlas_coins', 'title': 'Not Enough Netlas Coins', 'detail': 'Upgrade your plan.'},
                 'Netlas says this account has no Netlas Coins left: `Upgrade your plan`.'),
                (403, {'type': 'access_denied', 'detail': 'Your plan does not allow `this`.'},
                 'Netlas does not allow the host lookup with this account: `Your plan does not allow  this`.'),
                (429, {'type': 'daily_request_limit_exceeded', 'title': 'Daily request limit exceeded'},
                 'Netlas says the request limit of this account is reached: `Daily request limit exceeded`.'),
                (500, ValueError('not json'), 'Netlas answered the host lookup with HTTP 500.'),
                (200, ValueError('not json'), 'Netlas answered the host lookup with something that is not JSON.'),
                (200, ['x'], 'Netlas answered the host lookup with something other than a record.')):
            with self.subTest(status=status):
                result, text, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (status, body)})
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)

    def test_a_failed_request_is_not_shown(self):
        # The harness turns logging off, so only the reply is checked: no error text, no key.
        _, text, _ = _run(['192.0.2.10'], {'host/192.0.2.10/': (200, ConnectionError('nl-key-123 refused'))})
        self.assertEqual(text, 'The Netlas lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
