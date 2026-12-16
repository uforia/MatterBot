"""asnwhois shows CAIDA ASRank's record as a card, and replies to every failure."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from answered_lookups import run  # noqa: E402

# CAIDA ASRank's answer for AS15169, recorded on 2026-12-16 (trimmed).
RECORDED = {'data': {'asn': {
    'rank': 1629, 'asn': '15169', 'asnName': 'GOOGLE', 'source': 'ARIN', 'cliqueMember': True, 'seen': True, 'ixp': None,
    'longitude': -112.850699298129, 'latitude': 41.1690929585713, 'organization': {'orgId': 'f7b8c6de69'},
    'cone': {'numberAsns': 20, 'numberPrefixes': 5006, 'numberAddresses': 23746608}, 'country': {'iso': 'US'},
    'asnDegree': {'total': 327, 'customer': 19, 'peer': 300, 'provider': 8}}}}
# Nominatim's answer for those coordinates, recorded the same day (trimmed).
LOCATION = {'display_name': 'Box Elder County, Utah, United States', 'address': {'country': 'United States', 'country_code': 'us'}}
ASRANK = 'https://api.asrank.caida.org/v2/restful/asns/'


def _asn(**changes):
    asn = dict(RECORDED['data']['asn'], **changes)
    return {'data': {'asn': {key: value for key, value in asn.items() if value is not ...}}}


class LookupTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        _, text, asked = run('asnwhois', ['AS15169'], {'asrank': (200, RECORDED), 'nominatim': (200, LOCATION)})
        self.assertEqual([url for url, _ in asked], [ASRANK + '15169', 'https://nominatim.openstreetmap.org/reverse?'])
        self.assertEqual(asked[1][1]['params'], {'lat': 41.1690929585713, 'lon': -112.850699298129, 'format': 'json'})
        self.assertIn('MatterBot', asked[1][1]['headers']['User-Agent'])
        for row in ('| **Name** | `GOOGLE` |', '| **Country** | :flag-us: `US` |', '| **Rank** | `1629` |', '| **Registry** | `ARIN` |',
                    '| **Peers** | `300` |', '| **Providers** | `8` |', '| **Customers** | `19` |',
                    '| **Customer Cone** | `20 ASNs, 5006 prefixes, 23746608 addresses` |',
                    '| **Coordinates** | `41.1690929585713, -112.850699298129` |', '| **Location** | `Box Elder County, Utah, United States` |'):
            self.assertIn(row, text)
        self.assertIn('[OpenStreetMap contributors](https://www.openstreetmap.org/copyright)', text)

    def test_the_ways_to_write_it(self):
        for value in ('15169', 'as15169', 'AS015169'):
            with self.subTest(value=value):
                self.assertEqual(run('asnwhois', [value], {'asrank': (200, {'data': {'asn': None}})})[2][0][0], ASRANK + '15169')

    def test_what_the_record_has(self):
        # On main, a record without a country or a registry failed the lookup, and one without
        # coordinates had OpenStreetMap asked for lat=None.
        _, text, asked = run('asnwhois', ['AS15169'], {'asrank': (200, _asn(country=None, source=..., latitude=None, longitude=None))})
        self.assertEqual(len(asked), 1)
        self.assertIn('| **Name** | `GOOGLE` |', text)
        for absent in ('Country', 'Registry', 'Coordinates', 'Location', 'OpenStreetMap'):
            self.assertNotIn(absent, text)

    def test_no_address_for_the_coordinates(self):
        for location in ((200, {'error': 'Unable to geocode'}), (500, ValueError('x'))):
            with self.subTest(location=location):
                text = run('asnwhois', ['AS15169'], {'asrank': (200, RECORDED), 'nominatim': location})[1]
                self.assertIn('| **Coordinates** |', text)
                self.assertNotIn('Location', text)
                self.assertNotIn('OpenStreetMap', text)


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for answer, expected in (
                ((200, {'data': {'asn': None}}), 'CAIDA ASRank has no record of `AS64496`.'),
                # On main these two gave no reply at all.
                ((200, {'errors': [{'message': 'x'}]}), 'CAIDA ASRank sent no ASN record for `AS64496`.'),
                ((200, ValueError('x')), 'CAIDA ASRank sent no ASN record for `AS64496`.'),
                ((500, ValueError('x')), 'CAIDA ASRank answered HTTP 500 to the lookup of `AS64496`.'),
                ((200, {'data': {'asn': {}}}), 'CAIDA ASRank has no record of `AS64496`.')):
            with self.subTest(answer=answer):
                self.assertEqual(run('asnwhois', ['AS64496'], {'asrank': answer})[1], expected)
        self.assertEqual(run('asnwhois', ['AS64496'], {}, raises='ConnectionError')[1], 'The ASN WHOIS lookup failed; see the bot log for details.')

    def test_what_is_not_an_as_number(self):
        for value, expected in (('hello`@all', 'ASN WHOIS: `hello@all` is not an AS number.'),
                                ('AS4294967296', 'ASN WHOIS: `AS4294967296` is not an AS number.')):
            with self.subTest(value=value):
                # On main a value that was not a number gave no reply at all.
                self.assertEqual(run('asnwhois', [value], {})[1:], (expected, []))
        self.assertEqual(run('asnwhois', [], {})[1], 'Give `@asn` an AS number, such as `AS15169`.')


if __name__ == '__main__':
    unittest.main()
