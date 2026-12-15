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

SHA256 = 'ab' * 32
HOST = {'result': {'resource': {
    'ip': '192.0.2.10',
    'autonomous_system': {'asn': 64500, 'name': 'EXAMPLE-NET'},
    'location': {'city': 'Haarlem', 'country': 'Netherlands'},
    'operating_system': {'vendor': 'Canonical', 'product': 'Ubuntu', 'version': '24.04'},
    'labels': [{'value': 'REMOTE_ACCESS'}],
    'services': [
        {'port': 443, 'transport_protocol': 'tcp', 'protocol': 'HTTP', 'tls': {'version_selected': 'tls_1_3'},
         'software': [{'product': 'nginx', 'version': '1.27'}, {'product': 'nginx', 'version': '1.27'}],
         'banner': 'HTTP/1.1 200 OK\r\nServer: nginx | `x`'},
        {'port': 4444, 'transport_protocol': 'tcp', 'protocol': 'UNKNOWN', 'threats': [{'name': 'Cobalt Strike'}]},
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
    """`answers` maps the end of a request's address to (status, body). Returns (text, requests made, messages)."""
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
        return '\n'.join(m['text'] for m in result['messages']), asked, result['messages']


class HostTests(unittest.TestCase):
    def test_a_bare_address_is_looked_up_on_the_platform_api_with_the_token(self):
        text, asked, messages = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, HOST)})
        self.assertEqual(len(asked), 1)
        self.assertEqual(asked[0]['url'], 'https://api.platform.censys.io/v3/global/asset/host/192.0.2.10')
        self.assertEqual(asked[0]['headers']['Authorization'], 'Bearer tok-123')
        self.assertNotIn('X-Organization-ID', asked[0]['headers'])
        self.assertIn('**AS**: `AS64500` `EXAMPLE-NET`', text)
        self.assertIn('**Location**: `Haarlem, Netherlands`', text)
        self.assertIn('**OS**: `Canonical Ubuntu 24.04`', text)
        self.assertIn('| 443 | tcp | `HTTP` | tls_1_3 | `nginx 1.27` |', text)
        self.assertIn('| 4444 | tcp | `UNKNOWN` | - | - :warning: `Cobalt Strike` | - |', text)
        self.assertIn('**Associated DNS records**: `www.example.org` (a)', text)
        self.assertIn('**Reverse DNS names**: `host-10.example.net`', text)
        self.assertTrue(messages[1]['uploads'][0]['filename'].startswith('censys-ip-'))

    def test_a_banner_cannot_break_the_table(self):
        text, _, _ = _run(['ip', '192.0.2.10'], {'/host/192.0.2.10': (200, HOST)})
        row = next(line for line in text.splitlines() if line.startswith('| 443 '))
        self.assertEqual(row.count('|'), 7)
        self.assertEqual(row.count('`'), 6)  # three code spans: the service, the product and the banner

    def test_an_organization_is_sent_when_one_is_set(self):
        _, asked, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, HOST)}, {'organization': 'org-1'})
        self.assertEqual(asked[0]['headers']['X-Organization-ID'], 'org-1')

    def test_a_port_and_brackets_are_cut_off_and_ipv6_is_accepted(self):
        for typed, address in (('192.0.2.10:443', '192.0.2.10'), ('192[.]0[.]2[.]10', '192.0.2.10'), ('2001:db8::1', '2001:db8::1')):
            with self.subTest(typed=typed):
                _, asked, _ = _run([typed])
                self.assertTrue(asked[0]['url'].endswith('/global/asset/host/' + address))

    def test_an_address_censys_does_not_know(self):
        text, _, _ = _run(['192.0.2.99'])
        self.assertEqual(text, 'Censys does not know `192.0.2.99`.')

    def test_no_address(self):
        text, asked, _ = _run(['ip', 'example.org'])
        self.assertEqual((text, asked), ('Censys `ip` search: give an IP address.', []))


class CertificateTests(unittest.TestCase):
    def test_the_certificate_and_where_it_is_offered(self):
        text, asked, messages = _run([SHA256.upper()], {'/certificate/' + SHA256: (200, CERTIFICATE), '/search/query': (200, FOUND)})
        self.assertEqual([a['method'] for a in asked], ['GET', 'POST'])
        self.assertEqual(asked[1]['body'], {'query': 'host.services.cert.fingerprint_sha256 = "%s"' % SHA256, 'page_size': 10})
        self.assertIn('| **Subject** | `CN=example.org` |', text)
        self.assertIn('| **Valid** | 2026-10-01T00:00:00Z to 2026-12-30T00:00:00Z |', text)
        self.assertIn('| **Names** | `example.org`, `*.example.org` |', text)
        self.assertIn('**Offered by** (the first 2 of 14):', text)
        self.assertIn('| `192.0.2.10` | 443, 8443 | `host-10.example.net` |', text)
        self.assertIn('| `192.0.2.11` | 443 | - |', text)
        self.assertEqual(len([m for m in messages if m.get('uploads')]), 2)

    def test_an_account_that_may_not_search_still_gets_the_certificate(self):
        text, _, _ = _run(['cert', SHA256], {'/certificate/' + SHA256: (200, CERTIFICATE), '/search/query': (403, PROBLEM)})
        self.assertIn('| **Issuer** | `C=US, O=Example CA, CN=R11` |', text)
        self.assertIn('Where this certificate is offered was not looked up. Censys does not allow a search with this '
                      'account: `Your plan does not include search`.', text)

    def test_no_address_offers_it(self):
        text, _, _ = _run([SHA256], {'/certificate/' + SHA256: (200, CERTIFICATE), '/search/query': (200, {'result': {'hits': None}})})
        self.assertIn('Censys finds no address that offers this certificate now.', text)

    def test_an_unknown_certificate_is_not_searched_for(self):
        text, asked, _ = _run([SHA256])
        self.assertEqual(text, 'Censys does not know the certificate `%s`.' % SHA256)
        self.assertEqual(len(asked), 1)

    def test_not_a_fingerprint(self):
        text, asked, _ = _run(['cert', 'abc'])
        self.assertEqual((text, asked), ('Censys `cert` search: give the SHA256 fingerprint of a certificate.', []))


class CreditsTests(unittest.TestCase):
    def test_a_free_account(self):
        text, asked, _ = _run(['credits'], {'/accounts/users/credits': (200, {'result': {'balance': 87, 'resets_at': '2027-01-01T00:00:00Z'}})})
        self.assertTrue(asked[0]['url'].endswith('/v3/accounts/users/credits'))
        self.assertEqual(text, 'Censys account information for this Free account:\n**Credits left**: 87\n'
                               '**Next reset at**: 2027-01-01T00:00:00Z')

    def test_an_organization(self):
        answer = {'result': {'balance': 5000, 'credit_expirations': [
            {'balance': 4000, 'expires_at': '2027-09-01T00:00:00Z'}, {'balance': 1000, 'expires_at': '2027-03-01T00:00:00Z'}]}}
        text, asked, _ = _run(['account'], {'/organizations/org-1/credits': (200, answer)}, {'organization': 'org-1'})
        self.assertTrue(asked[0]['url'].endswith('/v3/accounts/organizations/org-1/credits'))
        self.assertIn('**Credits left**: 5000', text)
        self.assertIn('**First to expire**: 1000 credits at 2027-03-01T00:00:00Z', text)

    def test_no_balance_points_at_the_organization_setting(self):
        text, _, _ = _run(['credits'])
        self.assertIn('needs `organization` in `settings.py`', text)


class RefusalTests(unittest.TestCase):
    def test_without_a_token_nothing_is_sent(self):
        for token in ('<your-personal-access-token-here>', '', None):
            with self.subTest(token=token):
                text, asked, _ = _run(['192.0.2.10'], settings={'token': token})
                self.assertIn('Censys is not configured. Set `token` in `settings.py`', text)
                self.assertEqual(asked, [])

    def test_a_refused_token_says_what_censys_said(self):
        refusal = {'error': {'code': 401, 'status': 'Unauthorized', 'message': 'Access credentials are invalid'}}
        text, _, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (401, refusal)})
        self.assertEqual(text, 'Censys refused the token: `Access credentials are invalid`. Check `token` in `settings.py`.')

    def test_other_statuses_are_said_in_the_channel(self):
        for status, expected in ((403, 'Censys does not allow this lookup with this account: `Your plan does not include search`.'),
                                 (429, 'Censys says the rate limit or the credits of this account are used up: `Your plan does not include search`.'),
                                 (500, 'Censys answered this lookup with HTTP 500: `Your plan does not include search`.')):
            with self.subTest(status=status):
                text, _, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (status, PROBLEM)})
                self.assertEqual(text, expected)

    def test_an_answer_that_is_not_json_or_has_no_result(self):
        text, _, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, ValueError('not JSON'))})
        self.assertEqual(text, 'Censys answered this lookup with something that is not JSON.')
        text, _, _ = _run(['192.0.2.10'], {'/host/192.0.2.10': (200, {'error': 'x'})})
        self.assertEqual(text, 'Censys answered this lookup without a result.')

    def test_no_query_type(self):
        for params in ([], ['nonsense', 'x']):
            text, asked, _ = _run(params)
            self.assertEqual((text, asked), ('Specify a Censys query type: `ip`, `cert`, `credits`, `account`', []))

    def test_the_legacy_address_is_gone(self):
        source = (REPO_ROOT / 'commands' / 'censys' / 'command.py').read_text() + (REPO_ROOT / 'commands' / 'censys' / 'defaults.py').read_text()
        self.assertNotIn('search.censys.io/api/v2\'', source)
        self.assertNotIn("'secret'", source)


if __name__ == '__main__':
    unittest.main()
