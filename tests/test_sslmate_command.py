"""sslmate shows the certificates Cert Spotter has logged for a domain.

Cert Spotter (api.certspotter.com/v1/issuances) answers with a list of issuances, and with
an object holding `code` and `message` when it refuses. The module used to build its table
only when `'code' in` the answer: never for a list, so it showed no certificate at all.
"""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


def _issuance(n, not_before, revoked=False, names=('example.com',)):
    return {'id': str(n), 'cert_sha256': f'{n:064x}', 'dns_names': list(names),
            'issuer': {'friendly_name': 'Sectigo', 'name': 'C=GB, O=Sectigo Limited, CN=Sectigo DV E36'},
            'not_before': not_before, 'not_after': '2027-01-01T00:00:00Z', 'revoked': revoked}


def _run(answer, query='example.com', key=None, max_rows=None):
    """The module's reply text, and the requests it made."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.sslmate.command')
        harness._set_keys(command.settings)
        if key is not None:
            command.settings.APIURL['sslmate']['key'] = key
        if max_rows is not None:
            command.settings.MAX_ROWS = max_rows
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, answer, None
        messages = command.process('@sslmate', 'soc', 'alice', [query], [], None)['messages']
        return '\n'.join(message['text'] for message in messages), wire.calls


def _rows(text):
    return [line for line in text.splitlines() if line.startswith('| `')]


class CertificateTests(unittest.TestCase):
    def test_a_list_of_issuances_is_shown(self):
        text, _ = _run([_issuance(1, '2026-09-24T00:00:00Z', names=('*.example.com', 'example.com'))])
        self.assertIn('| Hostname(s) | Certificate Authority | SHA256 hash | Revocation Status |', text)
        self.assertEqual(_rows(text), ['| `*.example.com, example.com` | `Sectigo` | `%064x` | Not revoked |' % 1])

    def test_the_newest_come_first(self):
        text, _ = _run([_issuance(1, '2025-01-01T00:00:00Z'), _issuance(2, '2026-06-01T00:00:00Z'),
                        _issuance(3, '2025-06-01T00:00:00Z')])
        self.assertEqual([row.split('`')[5] for row in _rows(text)], ['%064x' % n for n in (2, 3, 1)])

    def test_at_most_max_rows_are_shown(self):
        text, _ = _run([_issuance(n, f'2026-0{n}-01T00:00:00Z') for n in range(1, 6)], max_rows=2)
        self.assertEqual(len(_rows(text)), 2)
        self.assertIn('_…3 older certificate(s) not shown._', text)

    def test_revoked_and_unknown(self):
        text, _ = _run([_issuance(1, '2026-01-01T00:00:00Z', revoked=True), _issuance(2, '2025-01-01T00:00:00Z', revoked=None)])
        self.assertEqual([row.rsplit('|', 2)[1].strip() for row in _rows(text)], ['**Revoked**', 'Unknown'])

    def test_no_certificates(self):
        self.assertEqual(_run([])[0], 'SSLMate: no certificates found for `example.com`.')

    def test_a_refusal_says_what_cert_spotter_said(self):
        text, _ = _run({'code': 'rate_limited', 'message': 'You have exceeded the rate limit.'})
        self.assertEqual(text, 'SSLMate: Cert Spotter refused the lookup: `You have exceeded the rate limit.`')


class RequestTests(unittest.TestCase):
    def test_the_domain_and_the_expanded_fields_are_asked_for(self):
        _, calls = _run([])
        self.assertEqual(calls[0]['url'], 'https://api.certspotter.com/v1/issuances?domain=example.com'
                         '&expand=dns_names&expand=issuer.friendly_name&expand=issuer.caa_domains')

    def test_a_url_is_looked_up_by_its_host(self):
        _, calls = _run([], query='https://alice@www.example.com:8443/login')
        self.assertTrue(calls[0]['url'].startswith('https://api.certspotter.com/v1/issuances?domain=www.example.com&'))

    def test_a_key_is_sent(self):
        _, calls = _run([], key='k-123')
        self.assertEqual(json.loads(calls[0]['carried'].split('}')[0] + '}').get('Authorization'), 'Bearer k-123')

    def test_the_placeholder_is_not_sent_as_a_key(self):
        # Cert Spotter answers without a key too, a few times an hour.
        _, calls = _run([], key='<your-API-key-here>')
        self.assertNotIn('Authorization', json.loads(calls[0]['carried'].split('}')[0] + '}'))


if __name__ == '__main__':
    unittest.main()
