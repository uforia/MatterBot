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

from matterbot_structured import to_legacy  # noqa: E402

# The live API's answer for 8.8.8.8 on the free tier, without a key.
RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'ip2locationio.json').read_text())
FREE_ANSWER = RECORDED['answer']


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


def _text(result):
    return to_legacy(result)['messages'][0]['text']


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **') or line.startswith('| ***')]


class Ip2locationioTests(unittest.TestCase):
    def test_the_recorded_answer_shows_location_network_and_proxy_flag(self):
        result, sent = _run([RECORDED['query']])
        self.assertEqual([(u, p) for u, p, _ in sent], [('https://api.ip2location.io/', {'ip': '8.8.8.8'})])
        text = _text(result)
        self.assertIn('**IP2Location.io**\n\nLocation of `8.8.8.8`, data from [IP2Location.io](https://www.ip2location.io):', text)
        self.assertEqual(_rows(text), [
            '| ***Location*** |  |',
            '| **Country** | :flag-us: `United States of America` |',
            '| **Region** | `California` |',
            '| **City** | `Mountain View` |',
            '| **Postal Code** | `94043` |',
            '| **UTC Offset** | `-08:00` |',
            '| **Coordinates** | `37.38605, -122.08385` |',
            '| ***Network*** |  |',
            '| **ASN** | `AS15169` |',
            '| **Organisation** | `Google LLC` |',
            '| ***Detection*** |  |',
            '| **Proxy** | :heavy_minus_sign: |',
        ])
        self.assertNotIn('Authorization', sent[0][2])

    def test_the_card_has_a_block_per_group(self):
        result, _ = _run(['8.8.8.8'])
        fields = to_legacy(result)['messages'][0]['card']['attachments'][0]['fields']
        self.assertEqual([field['title'] for field in fields if not field['value']], ['Location', 'Network', 'Detection'])

    def test_key_is_sent_as_a_header_not_in_the_url(self):
        _, sent = _run(['8.8.8.8'], key='SECRETKEY')
        url, params, headers = sent[0]
        self.assertEqual(headers.get('Authorization'), 'Bearer SECRETKEY')
        self.assertNotIn('SECRETKEY', url + json.dumps(params))

    def test_paid_proxy_flags_are_shown_when_present(self):
        answer = dict(FREE_ANSWER, is_proxy=True, usage_type='DCH',
                      proxy={'proxy_type': 'VPN', 'is_vpn': True, 'is_tor': False, 'is_data_center': True})
        result, _ = _run(['8.8.8.8'], payload=answer)
        rows = _rows(_text(result))
        self.assertIn('| **Usage Type** | `DCH` |', rows)
        self.assertEqual(rows[rows.index('| ***Detection*** |  |'):], [
            '| ***Detection*** |  |',
            '| **Proxy** | :exclamation: |',
            '| **VPN** | :exclamation: |',
            '| **TOR** | :heavy_minus_sign: |',
            '| **Data Center** | :exclamation: |',
            '| **Proxy Type** | `VPN` |',
        ])

    def test_api_error_is_reported_without_details(self):
        answer = {'error': {'error_code': 10001, 'error_message': 'Invalid IP address.'}}
        result, _ = _run(['8.8.8.8'], payload=answer, status_code=400)
        self.assertIn('Failed IP2Location.io lookup', _text(result))

    def test_an_answer_that_is_not_an_object_is_a_failed_lookup(self):
        result, _ = _run(['8.8.8.8'], payload=['8.8.8.8'])
        self.assertIn('Failed IP2Location.io lookup', _text(result))

    def test_an_answer_without_any_field_says_so(self):
        result, _ = _run(['8.8.8.8'], payload={'ip': '8.8.8.8', 'country_code': '-', 'asn': '-'})
        self.assertEqual(_text(result), 'IP2Location.io has no data for `8.8.8.8`.')

    def test_rate_limit_suggests_a_key(self):
        result, _ = _run(['8.8.8.8'], payload={}, status_code=429)
        self.assertIn('limit reached', _text(result))

    def test_non_ip_input_queries_nothing(self):
        for value in ('example.com', 'hello'):
            with self.subTest(value=value):
                result, sent = _run([value])
                self.assertEqual(sent, [])
                self.assertIn('You must specify an IP address', _text(result))

    # The API controls these strings; they must not post mentions, links or table rows.
    def test_api_text_cannot_break_out_of_its_cell(self):
        answer = dict(FREE_ANSWER, country_name='United` States', city_name='a` @here | b\nc',
                      asn='15169`', proxy={'proxy_type': 'VPN` [x](https://evil.example)'})
        answer['as'] = 'Org` @all `'
        rows = _rows(_text(_run(['8.8.8.8'], payload=answer)[0]))
        for expected in ('| **Country** | `United States` |',
                         '| **City** | `a @here ¦ b c` |',
                         '| **ASN** | `AS15169` |',
                         '| **Organisation** | `Org @all ` |',
                         '| **Proxy Type** | `VPN [x](https://evil.example)` |'):
            self.assertIn(expected, rows)

    def test_a_country_code_that_is_not_two_letters_gets_no_flag(self):
        for code in ('US: @all [click](https://evil.example) :x', 'usa', '-', 'U1', 'US\n'):
            with self.subTest(code=code):
                text = _text(_run(['8.8.8.8'], payload=dict(FREE_ANSWER, country_code=code))[0])
                self.assertNotIn(':flag-', text)
                self.assertNotIn('@all', text)
                self.assertIn('| **Country** | `United States of America` |', text)

    def test_a_country_name_with_other_characters_gets_no_flag(self):
        # The flag puts the name in the module's Markdown, so the name has to pass the check.
        for name in ('United States `@all`', 'A|B', 'Line\nbreak', 'France\n', '[x](https://evil.example)', 'Côte d`Ivoire'):
            with self.subTest(name=name):
                rows = _rows(_text(_run(['8.8.8.8'], payload=dict(FREE_ANSWER, country_name=name))[0]))
                country = [row for row in rows if row.startswith('| **Country**')]
                self.assertEqual(len(country), 1)
                self.assertNotIn(':flag-', country[0])
                self.assertRegex(country[0], r'^\| \*\*Country\*\* \| `[^`|]*` \|$')

    def test_a_country_name_with_letters_from_any_language_keeps_its_flag(self):
        rows = _rows(_text(_run(['8.8.8.8'], payload=dict(FREE_ANSWER, country_code='CI',
                                                            country_name="Côte d'Ivoire"))[0]))
        self.assertIn("| **Country** | :flag-ci: `Côte d'Ivoire` |", rows)


if __name__ == '__main__':
    unittest.main()
