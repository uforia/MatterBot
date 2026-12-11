"""ip2locationio renders the free and paid answers and keeps the key out of the URL."""

import importlib
import json
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

FREE_ANSWER = {
    "ip": "8.8.8.8", "country_code": "US", "country_name": "United States of America",
    "region_name": "California", "city_name": "Mountain View", "latitude": 37.38605,
    "longitude": -122.08385, "zip_code": "94043", "time_zone": "-08:00", "asn": "15169",
    "as": "Google LLC", "is_proxy": False,
}


class FakeResponse(object):
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code

    def json(self):
        if isinstance(self.payload, str):
            return json.loads(self.payload)
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _run(params, payload=None, status_code=200, key=None):
    """Run process() with the API answering `payload`. Returns (result, requests made)."""
    sent = []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')
    fake.RequestException = Exception

    def get(url, params=None, headers=None, timeout=None):
        sent.append((url, params, dict(headers or {})))
        return FakeResponse(FREE_ANSWER if payload is None else payload, status_code)
    fake.get = get
    sys.modules['requests'] = fake
    sys.modules.pop('commands.ip2locationio.command', None)
    try:
        command = importlib.import_module('commands.ip2locationio.command')
        command.settings.APIURL = {'ip2locationio': {'url': 'https://api.ip2location.io/', 'key': key}}
        return command.process('@ip2locationio', 'soc', 'alice', params, [], None), sent
    finally:
        sys.modules.pop('commands.ip2locationio.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


class Ip2locationioTests(unittest.TestCase):
    def test_free_answer_shows_location_network_and_proxy_flag(self):
        result, sent = _run(['8.8.8.8'])
        self.assertEqual([(u, p) for u, p, _ in sent], [('https://api.ip2location.io/', {'ip': '8.8.8.8'})])
        text = result['messages'][0]['text']
        for expected in (':flag-us:', 'Mountain View', '`-08:00`', '`AS15169`', 'Google LLC', '**Proxy** | :heavy_minus_sign:'):
            self.assertIn(expected, text)
        self.assertNotIn('Authorization', sent[0][2])

    def test_key_is_sent_as_a_header_not_in_the_url(self):
        _, sent = _run(['8.8.8.8'], key='SECRETKEY')
        url, params, headers = sent[0]
        self.assertEqual(headers.get('Authorization'), 'Bearer SECRETKEY')
        self.assertNotIn('SECRETKEY', url + json.dumps(params))

    def test_paid_proxy_flags_are_shown_when_present(self):
        answer = dict(FREE_ANSWER, is_proxy=True, usage_type='DCH',
                      proxy={'proxy_type': 'VPN', 'is_vpn': True, 'is_tor': False, 'is_data_center': True})
        result, _ = _run(['8.8.8.8'], payload=answer)
        text = result['messages'][0]['text']
        for expected in ('**VPN** | :exclamation:', '**TOR** | :heavy_minus_sign:', '`VPN`', '`DCH`'):
            self.assertIn(expected, text)

    def test_api_error_is_reported_without_details(self):
        answer = {'error': {'error_code': 10001, 'error_message': 'Invalid IP address.'}}
        result, _ = _run(['8.8.8.8'], payload=answer, status_code=400)
        self.assertIn('Failed IP2Location.io lookup', result['messages'][0]['text'])

    def test_rate_limit_suggests_a_key(self):
        result, _ = _run(['8.8.8.8'], payload={}, status_code=429)
        self.assertIn('limit reached', result['messages'][0]['text'])

    def test_non_ip_input_queries_nothing(self):
        for value in ('example.com', 'hello'):
            with self.subTest(value=value):
                result, sent = _run([value])
                self.assertEqual(sent, [])
                self.assertIn('You must specify an IP address', result['messages'][0]['text'])

    # The API controls these strings; they must not post mentions, links or table rows.
    def test_api_text_cannot_break_out_of_its_cell(self):
        answer = dict(FREE_ANSWER, country_name='United` States', city_name='a` @here | b\nc',
                      asn='15169`', proxy={'proxy_type': 'VPN` [x](https://evil.example)'})
        answer['as'] = 'Org` @all `'
        result, _ = _run(['8.8.8.8'], payload=answer)
        lines = result['messages'][0]['text'].splitlines()
        for expected in ('| **Country** | :flag-us: `United States` |',
                         '| **City** | `a @here / b c` |',
                         '| **ASN** | `AS15169` |',
                         '| **Organisation** | `Org @all ` |',
                         '| **Proxy Type** | `VPN [x](https://evil.example)` |'):
            self.assertIn(expected, lines)

    def test_a_country_code_that_is_not_two_letters_gets_no_flag(self):
        for code in ('US: @all [click](https://evil.example) :x', 'usa', '-', 'U1'):
            with self.subTest(code=code):
                result, _ = _run(['8.8.8.8'], payload=dict(FREE_ANSWER, country_code=code))
                text = result['messages'][0]['text']
                self.assertNotIn(':flag-', text)
                self.assertNotIn('@all', text)
                self.assertIn('| **Country** | `United States of America` |', text)


if __name__ == '__main__':
    unittest.main()
