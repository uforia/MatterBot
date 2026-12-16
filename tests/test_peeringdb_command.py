"""peeringdb shows a network's record as a card, and its exchanges and facilities as tables, from one request."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# PeeringDB's answer to net?asn=15169&depth=2, recorded on 2026-12-16 and trimmed; the exchange
# addresses are documentation ones. PeeringDB sends no `org` object in a `net` record.
GOOGLE = {'name': 'Google LLC', 'aka': 'Google, YouTube (for Google Fiber see AS16591 record)', 'info_type': 'Content',
          'info_traffic': '', 'info_scope': 'Global', 'info_ratio': 'Mostly Outbound', 'irr_as_set': 'RADB::AS-GOOGLE',
          'policy_general': 'Selective', 'info_prefixes4': 15000, 'info_prefixes6': 10000,
          'website': 'https://about.google/intl/en/',
          'netixlan_set': [
              {'ix_id': 2, 'name': 'DE-CIX Frankfurt', 'speed': 300000, 'ipaddr4': '192.0.2.4', 'ipaddr6': None},
              {'ix_id': 1, 'name': 'IX.br (PTT.br) São Paulo', 'speed': 800000, 'ipaddr4': '192.0.2.1', 'ipaddr6': '2001:db8::1'},
              {'ix_id': 3, 'name': 'AMS-IX', 'speed': 100, 'ipaddr4': '192.0.2.5', 'ipaddr6': '2001:db8::5'},
              {'ix_id': 1, 'name': 'IX.br (PTT.br) São Paulo', 'speed': 800000, 'ipaddr4': '192.0.2.2', 'ipaddr6': '2001:db8::2'}],
          'netfac_set': [
              {'name': 'Equinix AM5', 'city': 'Amsterdam', 'country': 'NL'},
              {'name': 'SmartHub Fujairah', 'city': 'Fujairah', 'country': 'AE'},
              {'name': 'Cirion Buenos Aires - BUE1', 'city': 'Buenos Aires', 'country': 'AR'}]}
NOT_FOUND = {'data': [], 'meta': {'error': 'Entity not found'}}


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return json.loads(json.dumps(self._payload))


def _run(params, status=200, payload=None, key='', **limits):
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.peeringdb.command')
        command.settings.APIURL['peeringdb']['key'] = key
        for name, value in limits.items():
            setattr(command.settings, name, value)
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs))
            return _Answer(status, payload if payload is not None else {'data': [GOOGLE], 'meta': {}})

        command.requests.get = get
        result = command.process('@peeringdb', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(message['text'] for message in to_legacy(result)['messages']), asked


class RecordTests(unittest.TestCase):
    def test_one_request(self):
        # On main: three, one each for the network, its exchanges and its facilities.
        _, _, asked = _run(['as15169'])
        (url, kwargs), = asked
        self.assertEqual((url, kwargs['params']), ('https://www.peeringdb.com/api/net', {'asn': 15169, 'depth': 2}))
        self.assertFalse(kwargs['allow_redirects'])
        self.assertNotIn('Authorization', kwargs['headers'])
        self.assertEqual(_run(['15169'], key='pdb-test-key')[2][0][1]['headers']['Authorization'], 'Api-Key pdb-test-key')

    def test_the_network(self):
        text = _run(['AS15169'])[1]
        for row in ('PeeringDB record for `AS15169`:', '| **Name** | `Google LLC` |', '| **Network Type** | `Content` |',
                    '| **IRR AS-set** | `RADB::AS-GOOGLE` |', '| **IPv4 Prefixes** | `15000` |',
                    '| **Website** | [https://about.google/intl/en/](https://about.google/intl/en/) |',
                    '| **Reference** | [PeeringDB AS15169](https://www.peeringdb.com/asn/15169) |'):
            self.assertIn(row, text)
        self.assertNotIn('Traffic', text)
        self.assertNotIn('Organisation', text)
        record = dict(GOOGLE, org={'name': 'Example Org'}, website='javascript:alert(1)')
        text = _run(['AS15169'], payload={'data': [record]})[1]
        self.assertIn('| **Organisation** | `Example Org` |', text)
        self.assertIn('| **Website** | `javascript:alert(1)` |', text)

    def test_one_row_per_exchange_the_most_capacity_first(self):
        result, text, _ = _run(['AS15169'])
        exchanges = result['responses'][1]
        self.assertEqual(exchanges['paragraph'], 'Internet exchanges, the most capacity first')
        self.assertIn('| `IX.br (PTT.br) São Paulo` | `2` | `1600 Gbps` | `192.0.2.1, 192.0.2.2` | `2001:db8::1, 2001:db8::2` |', text)
        self.assertEqual([record['fields'][0]['value'] for record in exchanges['records']],
                         ['IX.br (PTT.br) São Paulo', 'DE-CIX Frankfurt', 'AMS-IX'])
        self.assertIn('| `DE-CIX Frankfurt` | `1` | `300 Gbps` | `192.0.2.4` | `-` |', text)
        self.assertIn('| `AMS-IX` | `1` | `100 Mbps` |', text)

    def test_facilities_by_country_and_city(self):
        result = _run(['AS15169'])[0]
        self.assertEqual([record['fields'][0]['value'] for record in result['responses'][2]['records']],
                         ['SmartHub Fujairah', 'Cirion Buenos Aires - BUE1', 'Equinix AM5'])

    def test_the_limits(self):
        result, text, _ = _run(['AS15169'], MAX_IX=2, MAX_FAC=1)
        self.assertEqual((len(result['responses'][1]['records']), len(result['responses'][2]['records'])), (2, 1))
        self.assertIn('_2 of 3 exchanges are shown._', text)
        self.assertIn('_1 of 3 facilities are shown._', text)

    def test_without_exchanges_or_facilities(self):
        result = _run(['AS15169'], payload={'data': [dict(GOOGLE, netixlan_set=[], netfac_set=None)]})[0]
        self.assertEqual(len(result['responses']), 1)


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for status, payload, expected in (
                (404, NOT_FOUND, 'PeeringDB has no network record for `AS64496`.'),
                (200, {'data': [], 'meta': {}}, 'PeeringDB has no network record for `AS64496`.'),
                (403, {}, 'PeeringDB refused the key (HTTP 403): clear `key` in `settings.py`, or set a valid one.'),
                (429, {}, 'PeeringDB: rate-limited (HTTP 429). Try again later, or set an API key.'),
                (502, ValueError('x'), 'PeeringDB answered HTTP 502 to the lookup of `AS64496`.'),
                (200, ValueError('x'), 'PeeringDB sent no network record for `AS64496`.'),
                (200, {'data': 'x'}, 'PeeringDB sent no network record for `AS64496`.')):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run(['AS64496'], status, payload)[1], expected)

    def test_what_is_not_an_as_number(self):
        # On main this gave no reply at all.
        for value in ('hello', 'AS4294967296', 'a`b @here'):
            with self.subTest(value=value):
                _, text, asked = _run([value])
                self.assertEqual(asked, [])
                self.assertTrue(text.startswith('PeeringDB: `') and text.endswith('` is not an AS number.'), text)
        self.assertEqual(_run([])[1], 'Give `@peeringdb` an AS number, such as `AS15169`.')


if __name__ == '__main__':
    unittest.main()
