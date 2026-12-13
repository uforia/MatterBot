"""proxycheck asks about the value it was given (#385).

The answers have the shape proxycheck.io/v3 gave on 2026-12-13.
"""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402


def _record(hostname='one.one.one.one'):
    return {'network': {'asn': 'AS13335', 'range': '1.1.1.0/24', 'hostname': hostname, 'provider': 'Cloudflare, Inc.',
                        'organisation': 'APNIC', 'type': 'Hosting'},
            'location': {'country_code': 'AU', 'city_name': 'Sydney', 'region_name': None, 'latitude': -33.8, 'longitude': 151.2},
            'detections': {'proxy': False, 'vpn': True, 'risk': 40},
            'last_updated': '2026-12-12T13:01:24Z'}


def _run(query, payload, status=200, key=None):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.proxycheck.command')
        command.settings.APIURL['proxycheck']['key'] = key
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@proxycheck', 'soc', 'alice', [query], [], None)
        return '\n'.join(m['text'] for m in result['messages']), list(wire.calls)


class RequestTests(unittest.TestCase):
    def test_the_address_goes_in_the_path_of_a_get(self):
        text, calls = _run('1.1.1.1', {'status': 'ok', '1.1.1.1': _record()})
        self.assertEqual([c['url'] for c in calls], ['https://proxycheck.io/v3/1.1.1.1'])
        self.assertNotIn('ips', calls[0]['carried'])      # nothing in a body
        self.assertIn('**ProxyCheck for:** `1.1.1.1`', text)
        self.assertIn('| **ASN** | `AS13335` |', text)
        self.assertIn(':flag-au:', text)
        self.assertIn('| **VPN** | :exclamation: |', text)
        self.assertIn('| **Risk Score** | :warning: |', text)

    def test_the_key_is_a_parameter(self):
        _, calls = _run('1.1.1.1', {'1.1.1.1': _record()}, key='k1')
        self.assertEqual(calls[0]['url'], 'https://proxycheck.io/v3/1.1.1.1?key=k1')

    def test_an_email_address(self):
        text, calls = _run('test@mailinator.com', {'status': 'ok', 'test@mailinator.com': {'detections': {'disposable': True}}})
        self.assertEqual(calls[0]['url'], 'https://proxycheck.io/v3/test@mailinator.com')
        self.assertIn('| **Disposable** | :exclamation: |', text)

    def test_an_ipv6_address_written_another_way_in_the_answer(self):
        text, calls = _run('2606:4700:4700:0::1111', {'status': 'ok', '2606:4700:4700::1111': _record(hostname=None)})
        self.assertTrue(calls[0]['url'].endswith('/v3/2606:4700:4700:0::1111'))
        self.assertIn('| **ASN** | `AS13335` |', text)
        self.assertNotIn('None', text)


class AnswerTests(unittest.TestCase):
    def test_an_answer_about_another_address_is_said(self):
        text, _ = _run('8.8.8.8', {'status': 'ok', '203.0.113.9': _record()})
        self.assertEqual(text, 'ProxyCheck answered, but not about `8.8.8.8`.')

    def test_a_refusal_carries_the_apis_message(self):
        text, _ = _run('8.8.8.8', {'status': 'error', 'message': 'No valid IP Addresses supplied.'}, status=400)
        self.assertEqual(text, 'ProxyCheck did not answer the lookup (HTTP 400): `No valid IP Addresses supplied.`')

    def test_a_status_without_json(self):
        self.assertEqual(_run('8.8.8.8', ValueError('html'), status=502)[0], 'ProxyCheck did not answer the lookup (HTTP 502).')


if __name__ == '__main__':
    unittest.main()
