"""The censys module on the Censys Platform API (#384).

The answers here are built from the field names of Censys's published
specification (api.platform.censys.io/openapi.json, version 1.0.168). None of
them was recorded from the API.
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

SHA256 = 'ab' * 32
HOST = {'result': {'resource': {
    'ip': '192.0.2.10',
    'autonomous_system': {'asn': 64500, 'name': 'EXAMPLE-NET'},
    'location': {'city': 'Haarlem', 'country': 'Netherlands', 'country_code': 'NL'},
    'operating_system': {'vendor': 'Canonical', 'product': 'Ubuntu', 'version': '24.04'},
    'labels': [{'value': 'REMOTE_ACCESS'}],
    'services': [
        {'port': 443, 'transport_protocol': 'tcp', 'protocol': 'HTTP', 'tls': {'version_selected': 'tlsv1_3'},
         'software': [{'product': 'nginx', 'version': '1.27'}, {'product': 'nginx', 'version': '1.27'}],
         'banner': 'HTTP/1.1 200 OK\r\nServer: nginx | `x`'},
        {'port': 4444, 'transport_protocol': 'tcp', 'protocol': 'UNKNOWN', 'threats': [{'name': 'Cobalt Strike'}]},
        {'port': 22, 'transport_protocol': 'tcp', 'protocol': 'SSH', 'software': [{'vendor': 'OpenBSD', 'product': 'OpenSSH', 'version': '8.2'}],
         'vulns': [{'id': 'CVE-2023-0002', 'severity': 'medium'}, {'id': 'CVE-2024-0001', 'severity': 'critical'}, {'name': 'no-id'}]},
    ],
    'dns': {'forward_dns': {'www.example.org': {'name': 'www.example.org', 'record_type': 'a'}},
            'names': ['www.example.org'],
            'reverse_dns': {'names': ['host-10.example.net']}},
}}}
CERTIFICATE = {'result': {'resource': {
    'fingerprint_sha256': SHA256, 'names': ['example.org', '*.example.org'],
    'parsed': {'subject_dn': 'CN=example.org', 'issuer_dn': 'C=US, O=Example CA, CN=R11',
               'validity_period': {'not_before': '2026-10-01T00:00:00Z', 'not_after': '2026-12-30T00:00:00Z'}},
}}}
FOUND = {'result': {'total_hits': 14.0, 'hits': [
    {'host_v1': {'resource': {'ip': '192.0.2.10', 'dns': {'reverse_dns': {'names': ['host-10.example.net']}}},
                 'matched_services': [{'port': 443}, {'port': 8443}]}},
    {'host_v1': {'resource': {'ip': '192.0.2.11'}, 'matched_services': [{'port': 443}]}},
]}}
PROBLEM = {'title': 'Forbidden', 'status': 403, 'detail': 'Your plan does not include search.'}


def _run(params, answers=None, settings=None):
    """`answers` maps the end of a request's address to (status, body). Returns (the result, its text, requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.censys.command')
        command.settings.APIURL['censys'].update({'token': 'tok-123', 'organization': ''})
        command.settings.APIURL['censys'].update(settings or {})
        asked = []

        def answer(method):
            def call(url=None, headers=None, data=None, **kwargs):
                asked.append({'method': method, 'url': url, 'headers': headers or {}, 'body': json.loads(data) if data else None})
                status, body = next((v for k, v in (answers or {}).items() if url.endswith(k)), (404, {'title': 'Not Found'}))
                return harness._Response(status, body)
            return call

        command.requests.get, command.requests.post = answer('GET'), answer('POST')
        result = command.process('@censys', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


def _values(section, row=0):
    return {name: value for name, value, _ in _fields(section, row)}


class HostTests(unittest.TestCase):
    def test_a_bare_address_is_looked_up_on_the_platform_api_with_the_token(self):
        result, _, asked = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, HOST)})
        self.assertEqual(len(asked), 1)
        self.assertEqual(asked[0]['url'], 'https://api.platform.censys.io/v3/global/asset/host/192.0.2.10')
        self.assertEqual(asked[0]['headers']['Authorization'], 'Bearer tok-123')
        self.assertNotIn('X-Organization-ID', asked[0]['headers'])
        first = result['responses'][0]
        self.assertEqual(first['preamble'], 'Censys host record for `192.0.2.10`:')
        self.assertEqual(_fields(first), [
            ('IP Address', '192.0.2.10', 'ipv4-addr'), ('ASN', 'AS64500', None), ('AS Name', 'EXAMPLE-NET', None),
            ('Country', ':flag-nl: `Netherlands`', 'x-mb:markdown'), ('City', 'Haarlem', None), ('OS', 'Canonical Ubuntu 24.04', None),
            ('Labels', 'REMOTE_ACCESS', None), ('DNS Name (A)', 'www.example.org', 'domain-name'),
            ('Reverse DNS', 'host-10.example.net', 'domain-name'),
            ('Vulnerabilities', 'CVE-2024-0001 (critical), CVE-2023-0002 (medium), no-id', None)])
        self.assertTrue(result['uploads'][0]['filename'].startswith('censys-ip-'))

    def test_the_services_by_port(self):
        services = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, HOST)})[0]['responses'][1]
        self.assertEqual(services['paragraph'], 'Services (3 of 3)')
        self.assertEqual(_values(services, 0), {'Port': '22', 'Proto': 'tcp', 'Service': 'SSH', 'TLS': '-', 'Product': 'OpenSSH 8.2',
                                                'Threats': '-', 'Vulns': '3', 'Banner': '-'})
        self.assertEqual(_values(services, 1), {'Port': '443', 'Proto': 'tcp', 'Service': 'HTTP', 'TLS': 'TLSv1.3', 'Product': 'nginx 1.27',
                                                'Threats': '-', 'Vulns': '-', 'Banner': 'HTTP/1.1 200 OK Server: nginx | `x`'})
        self.assertEqual(_values(services, 2)['Threats'], 'Cobalt Strike')

    def test_a_threat_makes_the_card_red_and_a_serious_vulnerability_amber(self):
        self.assertEqual(_run(['192.0.2.10'], {'/host/192.0.2.10': (200, HOST)})[0]['responses'][0]['tone'], 'danger')
        services = [s for s in HOST['result']['resource']['services'] if not s.get('threats')]
        for severity, tone in (('critical', 'warning'), ('high', 'warning'), ('medium', None)):
            with self.subTest(severity=severity):
                answer = json.loads(json.dumps(HOST))
                answer['result']['resource']['services'] = services[:1] + [{'port': 1, 'vulns': [{'id': 'CVE-1', 'severity': severity}]}]
                self.assertEqual(_run(['192.0.2.10'], {'/host/192.0.2.10': (200, answer)})[0]['responses'][0].get('tone'), tone)

    def test_tls_versions_are_named(self):
        for selected, shown in (('tlsv1_2', 'TLSv1.2'), ('ss_lv_3', 'SSLv3'), ('dtlsv1_3', 'DTLSv1.3'), ('TLSV1_0', 'TLSv1.0'),
                                ('quic', 'quic'), ('', '-')):
            with self.subTest(selected=selected):
                answer = {'result': {'resource': {'ip': '192.0.2.10', 'services': [{'port': 443, 'tls': {'version_selected': selected}}]}}}
                services = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, answer)})[0]['responses'][1]
                self.assertEqual(_values(services)['TLS'], shown)

    def test_without_a_version_the_key_exchange_group_is_named(self):
        # Censys's answer for 8.8.8.8 on 443/tcp and 853/tcp: a `tls` object without `version_selected`.
        for tls, shown in (({'key_exchange_group': 'x25519', 'ecc_groups': ['x25519']}, 'x25519'),
                           ({'version_selected': 'tlsv1_3', 'key_exchange_group': 'x25519'}, 'TLSv1.3'),
                           ({'key_exchange_group': ['x25519']}, '-'),
                           ({'key_exchange_group': ''}, '-')):
            with self.subTest(tls=tls):
                answer = {'result': {'resource': {'ip': '192.0.2.10', 'services': [{'port': 853, 'tls': tls}]}}}
                services = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, answer)})[0]['responses'][1]
                self.assertEqual(_values(services)['TLS'], shown)

    def test_the_limits(self):
        answer = {'result': {'resource': {'ip': '192.0.2.10', 'services': [{'port': port} for port in range(30, 0, -1)],
                                          'dns': {'names': ['n%d.example.org' % n for n in range(12)]}}}}
        result, _, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, answer)})
        services = result['responses'][1]
        self.assertEqual(services['paragraph'], 'Services (25 of 30)')
        self.assertEqual(_values(services)['Port'], '1')
        self.assertEqual(services['raw_markdown'], '_The JSON file has the rest._')
        names = [field for field in _fields(result['responses'][0]) if field[0] == 'DNS Name']
        self.assertEqual(len(names), 10)
        self.assertIn(('DNS Names', 'and 2 more', None), _fields(result['responses'][0]))

    def test_an_address_censys_knows_nothing_about(self):
        result, text, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, {'result': {'resource': {'ip': '192.0.2.10'}}})})
        self.assertEqual(result['responses'], [{'preamble': 'Censys knows `192.0.2.10`, and nothing about it.'}])

    def test_an_organization_is_sent_when_one_is_set(self):
        _, _, asked = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, HOST)}, {'organization': 'org-1'})
        self.assertEqual(asked[0]['headers']['X-Organization-ID'], 'org-1')

    def test_a_port_and_brackets_are_cut_off_and_ipv6_is_accepted(self):
        for typed, address in (('192.0.2.10:443', '192.0.2.10'), ('192[.]0[.]2[.]10', '192.0.2.10'), ('2001:db8::1', '2001:db8::1')):
            with self.subTest(typed=typed):
                _, _, asked = _run([typed])
                self.assertTrue(asked[0]['url'].endswith('/global/asset/host/' + address))

    def test_an_ipv6_zone_is_no_address(self):
        for typed in ('fe80::1%eth0', 'fe80::1%`x`'):
            with self.subTest(typed=typed):
                self.assertEqual(_run([typed])[1:], ('Specify a Censys query type: `ip`, `cert`, `credits`, `account`', []))
                self.assertEqual(_run(['ip', typed])[1:], ('Censys `ip` search: give an IP address.', []))

    def test_an_address_censys_does_not_know(self):
        self.assertEqual(_run(['192.0.2.99'])[1], 'Censys does not know `192.0.2.99`.')

    def test_no_address(self):
        self.assertEqual(_run(['ip', 'example.org'])[1:], ('Censys `ip` search: give an IP address.', []))


class CertificateTests(unittest.TestCase):
    def test_the_certificate_and_where_it_is_offered(self):
        result, _, asked = _run([SHA256.upper()], {'/certificate/' + SHA256: (200, CERTIFICATE), '/search/query': (200, FOUND)})
        self.assertEqual([a['method'] for a in asked], ['GET', 'POST'])
        self.assertEqual(asked[1]['body'], {'query': 'host.services.cert.fingerprint_sha256 = "%s"' % SHA256, 'page_size': 10})
        first, offered = result['responses']
        self.assertEqual(first['preamble'], 'Censys certificate `%s`:' % SHA256)
        self.assertEqual(_fields(first), [
            ('Subject', 'CN=example.org', None), ('Issuer', 'C=US, O=Example CA, CN=R11', None),
            ('Valid From', '2026-10-01T00:00:00Z', None), ('Valid To', '2026-12-30T00:00:00Z', None),
            ('Name', 'example.org', 'domain-name'), ('Name', '*.example.org', 'domain-name')])
        self.assertNotIn('tone', first)
        self.assertEqual(offered['paragraph'], 'Offered by (the first 2 of 14)')
        self.assertEqual(_fields(offered), [('IP Address', '192.0.2.10', 'ipv4-addr'), ('Ports', '443, 8443', None),
                                            ('Reverse DNS', 'host-10.example.net', 'domain-name')])
        self.assertEqual(_values(offered, 1), {'IP Address': '192.0.2.11', 'Ports': '443', 'Reverse DNS': '-'})
        self.assertEqual([u['filename'].split('-2')[0] for u in result['uploads']], ['censys-cert', 'censys-cert-hosts'])

    def test_a_revoked_certificate_is_red(self):
        revoked = json.loads(json.dumps(CERTIFICATE))
        revoked['result']['resource']['revoked'] = True
        result, _, _ = _run([SHA256], {'/certificate/' + SHA256: (200, revoked), '/search/query': (200, FOUND)})
        self.assertEqual((_values(result['responses'][0])['Revoked'], result['responses'][0]['tone']), ('yes', 'danger'))

    def test_an_account_that_may_not_search_still_gets_the_certificate(self):
        result, _, _ = _run(['cert', SHA256], {'/certificate/' + SHA256: (200, CERTIFICATE), '/search/query': (403, PROBLEM)})
        self.assertEqual(_values(result['responses'][0])['Issuer'], 'C=US, O=Example CA, CN=R11')
        self.assertEqual(result['responses'][1], {'preamble': 'Where this certificate is offered was not looked up. Censys does not '
                                                              'allow a search with this account: `Your plan does not include search`.'})
        self.assertEqual(len(result['uploads']), 1)

    def test_no_address_offers_it(self):
        result, _, _ = _run([SHA256], {'/certificate/' + SHA256: (200, CERTIFICATE), '/search/query': (200, {'result': {'hits': None}})})
        self.assertEqual(result['responses'][1], {'preamble': 'Censys finds no address that offers this certificate now.'})

    def test_an_unknown_certificate_is_not_searched_for(self):
        _, text, asked = _run([SHA256])
        self.assertEqual(text, 'Censys does not know the certificate `%s`.' % SHA256)
        self.assertEqual(len(asked), 1)

    def test_not_a_fingerprint(self):
        self.assertEqual(_run(['cert', 'abc'])[1:], ('Censys `cert` search: give the SHA256 fingerprint of a certificate.', []))


class CreditsTests(unittest.TestCase):
    def test_a_free_account(self):
        result, _, asked = _run(['credits'], {'/accounts/users/credits': (200, {'result': {'balance': 87, 'resets_at': '2027-01-01T00:00:00Z'}})})
        self.assertTrue(asked[0]['url'].endswith('/v3/accounts/users/credits'))
        self.assertEqual(result['responses'][0]['preamble'], 'Censys account information for this Free account:')
        self.assertEqual(_values(result['responses'][0]), {'Credits Left': '87', 'Next Reset': '2027-01-01T00:00:00Z'})

    def test_an_organization(self):
        answer = {'result': {'balance': 5000, 'credit_expirations': [
            {'balance': 4000, 'expires_at': '2027-09-01T00:00:00Z'}, {'balance': 1000, 'expires_at': '2027-03-01T00:00:00Z'}]}}
        result, _, asked = _run(['account'], {'/organizations/org-1/credits': (200, answer)}, {'organization': 'org-1'})
        self.assertTrue(asked[0]['url'].endswith('/v3/accounts/organizations/org-1/credits'))
        self.assertEqual(_values(result['responses'][0]), {'Credits Left': '5000', 'First to Expire': '1000 credits at 2027-03-01T00:00:00Z'})

    def test_no_balance_points_at_the_organization_setting(self):
        self.assertIn('needs `organization` in `settings.py`', _run(['credits'])[1])


class RefusalTests(unittest.TestCase):
    def test_without_a_token_nothing_is_sent(self):
        for token in ('<your-personal-access-token-here>', '', None):
            with self.subTest(token=token):
                _, text, asked = _run(['192.0.2.10'], settings={'token': token})
                self.assertIn('Censys is not configured. Set `token` in `settings.py`', text)
                self.assertEqual(asked, [])

    def test_a_refused_token_says_what_censys_said(self):
        refusal = {'error': {'code': 401, 'status': 'Unauthorized', 'message': 'Access credentials are invalid'}}
        _, text, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (401, refusal)})
        self.assertEqual(text, 'Censys refused the token: `Access credentials are invalid`. Check `token` in `settings.py`.')

    def test_other_statuses_are_said_in_the_channel(self):
        for status, expected in ((403, 'Censys does not allow this lookup with this account: `Your plan does not include search`.'),
                                 (429, 'Censys says the rate limit or the credits of this account are used up: `Your plan does not include search`.'),
                                 (500, 'Censys answered this lookup with HTTP 500: `Your plan does not include search`.')):
            with self.subTest(status=status):
                _, text, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (status, PROBLEM)})
                self.assertEqual(text, expected)

    def test_an_answer_that_is_not_json_or_has_no_result(self):
        _, text, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, ValueError('not JSON'))})
        self.assertEqual(text, 'Censys answered this lookup with something that is not JSON.')
        _, text, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, {'error': 'x'})})
        self.assertEqual(text, 'Censys answered this lookup without a result.')

    def test_no_query_type(self):
        for params in ([], ['nonsense', 'x']):
            _, text, asked = _run(params)
            self.assertEqual((text, asked), ('Specify a Censys query type: `ip`, `cert`, `credits`, `account`', []))

    def test_the_legacy_address_is_gone(self):
        source = (REPO_ROOT / 'commands' / 'censys' / 'command.py').read_text() + (REPO_ROOT / 'commands' / 'censys' / 'defaults.py').read_text()
        self.assertNotIn('search.censys.io/api/v2\'', source)
        self.assertNotIn("'secret'", source)


if __name__ == '__main__':
    unittest.main()
