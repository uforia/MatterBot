"""geolookup shows OpenStreetMap's address for a latitude and longitude as a card."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from answered_lookups import run  # noqa: E402

# Nominatim's answer for 52.3731, 4.8926, recorded on 2026-12-16 (trimmed).
RECORDED = {'place_id': 156083366, 'licence': 'Data © OpenStreetMap contributors, ODbL 1.0. http://osm.org/copyright',
            'osm_type': 'node', 'lat': '52.3733144', 'lon': '4.8926932', 'class': 'amenity', 'type': 'bench',
            'display_name': 'Dam, Centrum, Amsterdam, Noord-Holland, Nederland, 1012 NP, Nederland',
            'address': {'road': 'Dam', 'city': 'Amsterdam', 'country': 'Nederland', 'country_code': 'nl'}}
USAGE = 'Geolookup: give a latitude from -90 to 90 and a longitude from -180 to 180, such as `@geo 52.3731 4.8926`.'


class LookupTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        _, text, asked = run('geolookup', ['52.3731', '4.8926'], {'nominatim': (200, RECORDED)})
        [(url, kwargs)] = asked
        self.assertEqual((url, kwargs['params']), ('https://nominatim.openstreetmap.org/reverse?', {'lat': '52.3731', 'lon': '4.8926', 'format': 'json'}))
        self.assertIn('MatterBot', kwargs['headers']['User-Agent'])
        for row in ('| **Address** | `Dam, Centrum, Amsterdam, Noord-Holland, Nederland, 1012 NP, Nederland` |',
                    '| **Country** | :flag-nl: `Nederland` |',
                    '| **Map** | [OpenStreetMap](https://www.openstreetmap.org/?mlat=52.3731&mlon=4.8926#map=17/52.3731/4.8926) |'):
            self.assertIn(row, text)
        self.assertIn('[OpenStreetMap contributors](https://www.openstreetmap.org/copyright)', text)

    def test_pasted_as_one_pair(self):
        # On main, `52.3731,4.8926` was refused.
        for params in (['52.3731,4.8926'], ['52.3731,', '4.8926'], ['-33.8568', '151.2153']):
            with self.subTest(params=params):
                self.assertEqual(len(run('geolookup', params, {'nominatim': (200, RECORDED)})[2]), 1)

    def test_what_is_not_a_place(self):
        # On main, 999 and 1.2.3 were sent.
        for params in ([], ['52.3731'], ['999', '4.8926'], ['52.3731', '181'], ['1.2.3', '4'], ['52', '4', '7'], ['a', 'b']):
            with self.subTest(params=params):
                self.assertEqual(run('geolookup', params, {})[1:], (USAGE, []))

    def test_without_a_country(self):
        text = run('geolookup', ['52.3731', '4.8926'], {'nominatim': (200, {'display_name': 'Somewhere'})})[1]
        self.assertIn('| **Address** | `Somewhere` |', text)
        self.assertNotIn('Country', text)


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for answer, expected in (
                # On main: "`unknown`".
                ((200, {'error': 'Unable to geocode'}), 'OpenStreetMap has no address for latitude `0`, longitude `-30`.'),
                ((429, {}), 'OpenStreetMap answered HTTP 429 to the lookup of latitude `0`, longitude `-30`.'),
                ((200, ValueError('x')), 'OpenStreetMap sent no JSON for latitude `0`, longitude `-30`.')):
            with self.subTest(answer=answer):
                self.assertEqual(run('geolookup', ['0', '-30'], {'nominatim': answer})[1], expected)
        self.assertEqual(run('geolookup', ['0', '-30'], {}, raises='ConnectionError')[1], 'The geolookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
