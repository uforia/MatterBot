"""vpndetection shows whether an address is a VPN, a Tor exit or a relay, with its network and location, as one card."""

import copy
import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'vpndetection.json').read_text())
ANSWER = RECORDED['answer']


def _run(value, payload=None, status=200, raise_exc=None, key=None):
    """process() with the API answering `payload`: (the rendered message or None, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.vpndetection.command')
        if key:
            command.settings.APIURL['vpndetection']['key'] = key
        wire.calls, wire.status, wire.raise_exc = [], status, raise_exc
        wire.payload = ANSWER if payload is None else payload
        result = command.process('@vpndetection', 'soc', 'alice', [value], [], None)
        message = to_legacy(result)['messages'][0] if result else None
        return message, wire.calls


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| **') or line.startswith('| ***')]


def _headers(message):
    return [field['title'] for field in message['card']['attachments'][0]['fields'] if not field['value']]


# The live API's answer for a Tor exit node, the example in the module's help, without a key, on 2026-12-15.
TOR_EXIT = {
    "ip": "185.220.101.1",
    "is_bogon": False,
    "is_vpn": False,
    "is_relay": False,
    "is_tor": True,
    "is_anycast": False,
    "relay": {},
    "tor": {
        "provider": "",
        "provider_name": "",
        "confidence": "high",
        "last_seen": "2026-12-15"
    },
    "location": {
        "continent": "EU",
        "continent_name": "Europe",
        "country": "DE",
        "country_name": "Germany",
        "timezone": "Europe/Berlin",
        "currency_code": "EUR",
        "currency_name": "Euro",
        "currency_symbol": "€",
        "flag_emoji": "🇩🇪",
        "flag_unicode": "U+1F1E9 U+1F1EA"
    },
    "asn": {
        "asn": 60729,
        "name": "Stiftung Erneuerbare Freiheit",
        "domain": "zwiebelfreunde.de",
        "prefix": "185.220.101.0/24",
        "country": "DE",
        "rpki_status": "valid"
    },
    "hostname": "berlin01.tor-exit.artikel10.org"
}


class VpndetectionTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        message, calls = _run('8.8.8.8')
        self.assertEqual([call['url'] for call in calls], ['https://api.vpndetection.io/8.8.8.8'])
        self.assertTrue(message['text'].startswith('**VPNDetection**\n\nLookup of `8.8.8.8`:'))
        self.assertEqual(_rows(message), [
            '| ***Detection*** |  |',
            '| **VPN** | :heavy_minus_sign: |',
            '| **TOR** | :heavy_minus_sign: |',
            '| **Privacy Relay** | :heavy_minus_sign: |',
            '| **Anycast** | :exclamation: |',
            '| **Bogon** | :heavy_minus_sign: |',
            '| ***Network*** |  |',
            '| **ASN** | `AS15169` |',
            '| **CIDR** | `8.8.8.0/24` |',
            '| **Organisation** | `Google LLC` |',
            '| **Domain** | `google.com` |',
            '| **Hostname** | `dns.google` |',
            '| ***Location*** |  |',
            '| **Country** | :flag-us: `United States` |',
            '| **Timezone** | `America/Los_Angeles` |',
        ])
        self.assertEqual(_headers(message), ['Detection', 'Network', 'Location'])
        self.assertNotIn('color', message['card']['attachments'][0])

    def test_a_tor_exit_has_its_details_and_an_amber_card(self):
        message, _ = _run('185.220.101.1', TOR_EXIT)
        rows = _rows(message)
        self.assertIn('| **TOR** | :exclamation: |', rows)
        self.assertEqual(rows[rows.index('| ***TOR*** |  |'):rows.index('| ***Network*** |  |')],
                         ['| ***TOR*** |  |', '| **Confidence** | `high` |', '| **Last Seen** | `2026-12-15` |'])
        self.assertEqual(_headers(message), ['Detection', 'TOR', 'Network', 'Location'])
        self.assertEqual(message['card']['attachments'][0]['color'], '#E8A317')

    def test_a_vpn_or_a_relay_makes_the_card_amber_too(self):
        for flag in ('is_vpn', 'is_relay'):
            with self.subTest(flag=flag):
                message, _ = _run('8.8.8.8', dict(ANSWER, **{flag: True}))
                self.assertEqual(message['card']['attachments'][0]['color'], '#E8A317')

    def test_relay_details_are_shown_for_a_relay(self):
        answer = dict(ANSWER, is_relay=True, relay={'provider_name': 'iCloud Private Relay', 'confidence': 'high'})
        rows = _rows(_run('8.8.8.8', answer)[0])
        self.assertEqual(rows[rows.index('| ***Privacy Relay*** |  |'):rows.index('| ***Network*** |  |')],
                         ['| ***Privacy Relay*** |  |', '| **Provider** | `iCloud Private Relay` |', '| **Confidence** | `high` |'])

    def test_details_without_the_hit_are_not_shown(self):
        answer = copy.deepcopy(TOR_EXIT)
        answer['is_tor'] = False
        message, _ = _run('185.220.101.1', answer)
        self.assertEqual(_headers(message), ['Detection', 'Network', 'Location'])
        self.assertNotIn('Confidence', message['text'])

    def test_an_ipv6_address_is_looked_up_too(self):
        _, calls = _run('2001:4860:4860::8888')
        self.assertEqual([call['url'] for call in calls], ['https://api.vpndetection.io/2001:4860:4860::8888'])

    def test_the_key_goes_in_a_header_not_in_the_url(self):
        _, calls = _run('8.8.8.8', key='SECRETKEY')
        self.assertIn('Bearer SECRETKEY', calls[0]['carried'])
        self.assertNotIn('SECRETKEY', calls[0]['url'] + calls[0]['params'])

    def test_a_failed_request_and_an_answer_that_is_no_object(self):
        for payload, status in ((ANSWER, 429), (['8.8.8.8'], 200)):
            with self.subTest(status=status):
                self.assertIn('Failed VPNDetection lookup', _run('8.8.8.8', payload, status)[0]['text'])

    def test_an_answer_without_the_detection_flags_is_a_failed_lookup(self):
        # Every real answer carries the is_* flags, a bogon's too: one without them is no
        # vpndetection answer, and a "no data" reply would read as a clean address.
        for payload in ({}, {'ip': '8.8.8.8'}, {'error': 'not a valid IP address'},
                        {'error': {'message': 'Invalid value.'}}, {'ip': '8.8.8.8', 'hostname': 'dns.google'}):
            with self.subTest(payload=payload):
                text = _run('8.8.8.8', payload)[0]['text']
                self.assertIn('Failed VPNDetection lookup', text)
                self.assertNotIn('no data', text)

    def test_a_bogon_answer_still_shows_its_flags(self):
        # Recorded from api.vpndetection.io for 192.0.2.1 (TEST-NET-1): flags set, the rest empty.
        bogon = {'ip': '192.0.2.1', 'is_bogon': True, 'is_vpn': False, 'is_relay': False, 'is_tor': False,
                 'is_anycast': False, 'relay': {}, 'tor': {},
                 'location': {'country': '', 'country_name': '', 'timezone': ''},
                 'asn': {'asn': 0, 'name': '', 'domain': '', 'prefix': ''}, 'hostname': ''}
        message = _run('192.0.2.1', bogon)[0]
        self.assertNotIn('Failed', message.get('text', ''))
        self.assertIn('| **Bogon** | :exclamation: |', _rows(message))

    def test_anything_but_an_address_asks_nothing(self):
        for value in ('example.com', 'hello'):
            with self.subTest(value=value):
                message, calls = _run(value)
                self.assertEqual(calls, [])
                self.assertEqual(message['text'], 'You must specify an IP address!')

    # The API controls these strings; they must not post mentions, links or table rows.
    def test_api_text_stays_in_its_code_span(self):
        answer = copy.deepcopy(TOR_EXIT)
        answer['tor']['confidence'] = 'high` @all | x'
        answer['hostname'] = 'a`[x](https://evil.example)\nb'
        answer['location'].update(country_name='Ger`many')
        rows = _rows(_run('185.220.101.1', answer)[0])
        for expected in ('| **Confidence** | `high @all ¦ x` |', '| **Hostname** | `a[x](https://evil.example) b` |',
                         '| **Country** | `Germany` |'):
            self.assertIn(expected, rows)


if __name__ == '__main__':
    unittest.main()
