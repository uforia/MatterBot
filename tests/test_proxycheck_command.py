"""proxycheck asks about the value it was given (#385), and shows ProxyCheck's record as a card.

The answers have the shape proxycheck.io/v3 gave on 2026-12-13 and 2026-12-16; the values are made up.
"""

import copy
import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402


def _record(hostname='one.one.one.one'):
    return {'network': {'asn': 'AS13335', 'range': '1.1.1.0/24', 'hostname': hostname, 'provider': 'Cloudflare, Inc.',
                        'organisation': 'APNIC', 'type': 'Hosting'},
            'location': {'country_name': 'Australia', 'country_code': 'AU', 'city_name': 'Sydney', 'region_name': None,
                         'latitude': -33.8, 'longitude': 151.2},
            'detections': {'proxy': False, 'vpn': True, 'risk': 40, 'confidence': 90,
                           'first_seen': '2026-12-01T10:00:00Z', 'last_seen': '2026-12-12T13:00:00Z', 'times_seen': 3},
            'attack_history': {'vulnerability_probing': 17, 'login_attempt': 1},
            'last_updated': '2026-12-12T13:01:24Z'}


def _run(query, payload, status=200, key=None, raise_exc=None):
    """process() for `query` with ProxyCheck answering (status, payload); returns (the result, its text, the calls)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.proxycheck.command')
        command.settings.APIURL['proxycheck']['key'] = key
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, raise_exc
        result = command.process('@proxycheck', 'soc', 'alice', [query], [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), list(wire.calls)


def _fields(result):
    return {field['name']: field for field in result['responses'][0]['records'][0]['fields']}


class RequestTests(unittest.TestCase):
    def test_the_address_goes_in_the_path_of_a_get(self):
        _, text, calls = _run('1.1.1.1', {'status': 'ok', '1.1.1.1': _record()})
        self.assertEqual([c['url'] for c in calls], ['https://proxycheck.io/v3/1.1.1.1'])
        self.assertNotIn('ips', calls[0]['carried'])      # nothing in a body
        self.assertTrue(text.startswith('**ProxyCheck**\n\nProxyCheck for `1.1.1.1`:'))

    def test_the_key_is_a_parameter(self):
        _, _, calls = _run('1.1.1.1', {'1.1.1.1': _record()}, key='k1')
        self.assertEqual(calls[0]['url'], 'https://proxycheck.io/v3/1.1.1.1?key=k1')

    def test_an_address_with_any_port(self):
        for value in ('1.1.1.1:8080', '1[.]1[.]1[.]1:443'):
            with self.subTest(value=value):
                _, _, calls = _run(value, {'1.1.1.1': _record()})
                self.assertEqual(calls[0]['url'], 'https://proxycheck.io/v3/1.1.1.1')

    def test_an_email_address(self):
        result, _, calls = _run('test@mailinator.com', {'status': 'ok', 'test@mailinator.com': {'detections': {'disposable': True}}})
        self.assertEqual(calls[0]['url'], 'https://proxycheck.io/v3/test@mailinator.com')
        self.assertEqual(_fields(result)['Flagged']['value'], 'Disposable')

    def test_an_ipv6_address_written_another_way_in_the_answer(self):
        result, text, calls = _run('2606:4700:4700:0::1111', {'status': 'ok', '2606:4700:4700::1111': _record(hostname=None)})
        self.assertTrue(calls[0]['url'].endswith('/v3/2606:4700:4700:0::1111'))
        self.assertEqual(_fields(result)['ASN']['value'], 'AS13335')
        self.assertNotIn('Hostname', _fields(result))
        self.assertNotIn('None', text)

    def test_no_address_or_email_gets_a_reply_and_no_request(self):
        for value in ('not an address', 'fe80::1%`@all`', '999.1.1.1'):
            with self.subTest(value=value):
                _, text, calls = _run(value, {})
                self.assertEqual((text, calls), ('You must specify an IP address or email address!', []))


class AnswerTests(unittest.TestCase):
    def test_the_network_location_and_detections(self):
        result, text, _ = _run('1.1.1.1', {'1.1.1.1': _record()})
        fields = _fields(result)
        self.assertEqual({name: field['group'] for name, field in fields.items()}, {
            'Type': 'Network', 'Hostname': 'Network', 'Range': 'Network', 'ASN': 'Network', 'Organisation': 'Network',
            'Provider': 'Network', 'City': 'Location', 'Country': 'Location', 'Map': 'Location', 'Risk': 'Detections',
            'Confidence': 'Detections', 'Flagged': 'Detections', 'Not Flagged': 'Detections', 'First Seen': 'Detections',
            'Last Seen': 'Detections', 'Times Seen': 'Detections', 'Attacks': 'Detections', 'Last Updated': 'Detections'})
        self.assertIn('| **Hostname** | `one[.]one.one.one` |', text)
        self.assertIn('| **Country** | :flag-au: `Australia` |', text)
        self.assertIn('| **Map** | [OpenStreetMap](https://www.openstreetmap.org/?mlat=-33.8&mlon=151.2&zoom=12) |', text)
        self.assertEqual((fields['Risk']['value'], fields['Confidence']['value']), ('40 of 100', '90 of 100'))
        self.assertEqual((fields['Flagged']['value'], fields['Not Flagged']['value']), ('VPN', 'Proxy'))
        self.assertEqual(fields['Attacks']['value'], 'vulnerability probing: 17, login attempt: 1')

    def test_the_risk_score_colours_the_card(self):
        for risk, tone in ((0, 'good'), (32, 'good'), (33, 'warning'), (74, 'warning'), (75, 'danger'), (100, 'danger')):
            with self.subTest(risk=risk):
                record = _record()
                record['detections']['risk'] = risk
                self.assertEqual(_run('1.1.1.1', {'1.1.1.1': record})[0]['responses'][0]['tone'], tone)
        record = _record()
        record['detections']['risk'] = 'high'
        result = _run('1.1.1.1', {'1.1.1.1': record})[0]
        self.assertNotIn('tone', result['responses'][0])
        self.assertNotIn('Risk', _fields(result))

    def test_nothing_flagged(self):
        record = _record()
        record['detections'].update(vpn=False)
        self.assertEqual(_fields(_run('1.1.1.1', {'1.1.1.1': record})[0])['Flagged']['value'], 'none')

    def test_the_operator_by_name(self):
        record = dict(_record(), operator={'name': 'Example VPN', 'url': 'https://example.com'})
        self.assertEqual(_fields(_run('1.1.1.1', {'1.1.1.1': record})[0])['Operator']['value'], 'Example VPN')

    def test_a_flag_and_a_map_only_for_values_of_their_shape(self):
        record = copy.deepcopy(_record())
        record['location'].update(country_code='`@all`', latitude='1); [x](https://example.com', longitude=2)
        result, text, _ = _run('1.1.1.1', {'1.1.1.1': record})
        self.assertIn('| **Country** | `Australia` |', text)
        self.assertNotIn(':flag', text)
        self.assertNotIn('Map', _fields(result))

    def test_a_record_with_nothing_in_it(self):
        self.assertEqual(_run('1.1.1.1', {'1.1.1.1': {}})[1], 'ProxyCheck has nothing on `1.1.1.1`.')

    def test_an_answer_about_another_address_is_said(self):
        _, text, _ = _run('8.8.8.8', {'status': 'ok', '203.0.113.9': _record()})
        self.assertEqual(text, 'ProxyCheck answered, but not about `8.8.8.8`.')

    def test_an_answer_with_a_message_and_no_record(self):
        _, text, _ = _run('8.8.8.8', {'status': 'denied', 'message': 'Daily limit `reached`.'})
        self.assertEqual(text, 'ProxyCheck did not answer about `8.8.8.8`: `Daily limit reached.`')


class FailureTests(unittest.TestCase):
    def test_a_refusal_carries_the_apis_message(self):
        _, text, _ = _run('8.8.8.8', {'status': 'error', 'message': 'No valid IP Addresses supplied.'}, status=400)
        self.assertEqual(text, 'ProxyCheck did not answer the lookup (HTTP 400): `No valid IP Addresses supplied.`')

    def test_a_status_without_json(self):
        self.assertEqual(_run('8.8.8.8', ValueError('html'), status=502)[1], 'ProxyCheck did not answer the lookup (HTTP 502).')

    def test_a_200_without_json(self):
        self.assertEqual(_run('8.8.8.8', ValueError('html'))[1], 'ProxyCheck returned a non-JSON response.')

    def test_a_request_that_raises_does_not_show_the_key(self):
        _, text, _ = _run('8.8.8.8', {}, key='k1', raise_exc=OSError('GET https://proxycheck.io/v3/8.8.8.8?key=k1 refused'))
        self.assertEqual(text, 'The ProxyCheck lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
