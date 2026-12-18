"""The wigle module on WiGLE's API v2: network/search and network/detail.

The answers here are built in the shapes of WiGLE's OpenAPI description
(https://api.wigle.net/swagger.json: NetSearchResponse, WiFiNetwork,
WiFiNetworkDetailResponse and the status codes of both operations), with a MAC
address and coordinates made up for the tests. None of them was recorded from
the API.
"""

import importlib
import logging
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy, validate_structured  # noqa: E402

BASE = 'https://api.wigle.net/api/v2/'
NET = {'trilat': 52.3676, 'trilong': 4.9041, 'ssid': 'ExampleNet', 'firsttime': '2026-01-01T00:00:00.000Z',
       'lasttime': '2026-12-01T00:00:00.000Z', 'lastupdt': '2026-12-02T00:00:00.000Z', 'netid': '00:00:5E:00:53:01',
       'type': 'infra', 'channel': 6, 'frequency': 2437, 'encryption': 'wpa2', 'road': 'Example Street',
       'housenumber': '1', 'postalcode': '1000 AA', 'city': 'Amsterdam', 'region': 'NH', 'country': 'NL'}


def _search(results, total=None):
    return {'success': True, 'totalResults': len(results) if total is None else total, 'first': 1,
            'last': len(results), 'resultCount': len(results), 'results': results, 'searchAfter': '1'}


def _detail(record):
    return {'success': True, 'wifi': True, 'addresses': [], 'results': [record] if record else []}


def _run(params, status=200, body=None, name='wg-name', token='wg-token-123', settings=None, logs=None):
    """Returns (the result, its text, requests made); with `logs`, a list, what the module logged goes in it."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.wigle.command')
        command.settings.APIURL['wigle'].update(name=name, token=token)
        for key, value in (settings or {}).items():
            setattr(command.settings, key, value)
        asked = []

        def get(url=None, params=None, **kwargs):
            asked.append({'url': url, 'params': dict(params or {}), 'auth': kwargs.get('auth'),
                          'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, _search([NET]) if body is None else body)

        command.requests.get = get
        if logs is None:
            result = command.process('@wigle', 'soc', 'alice', list(params), [], None)
        else:
            # The harness turns logging off.
            logging.disable(logging.NOTSET)
            with unittest.TestCase().assertLogs('MatterBot', 'ERROR') as caught:
                result = command.process('@wigle', 'soc', 'alice', list(params), [], None)
            logs.extend(caught.output)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


class SearchTests(unittest.TestCase):
    def test_a_name_is_searched_as_a_part_of_the_name(self):
        result, _, asked = _run(['ssid', 'Example'])
        # The fake HTTPBasicAuth gives ('auth', name, token).
        self.assertEqual(asked, [{'url': BASE + 'network/search', 'params': {'ssidlike': '%Example%', 'resultsPerPage': 10},
                                  'auth': ('auth', 'wg-name', 'wg-token-123'), 'redirects': False}])
        self.assertEqual(validate_structured(result), [])
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']),
                         ('WiGLE networks with a name containing `Example` (1):', 'table'))
        self.assertEqual(_fields(section), [
            ('BSSID', '00:00:5E:00:53:01', 'mac-addr'), ('SSID', 'ExampleNet', None), ('Encryption', 'wpa2', None),
            ('Channel', 6, None), ('Location', '52.3676,4.9041', None), ('Place', 'Amsterdam, NL', None),
            ('Last seen', '2026-12-01', None)])

    def test_a_name_with_a_wildcard_is_sent_as_it_is(self):
        result, _, asked = _run(['Example%Net'])
        self.assertEqual(asked[0]['params']['ssidlike'], 'Example%Net')
        self.assertEqual(result['responses'][0]['preamble'], 'WiGLE networks named like `Example%Net` (1):')

    def test_rows_past_max_results_are_counted_not_shown(self):
        result, _, asked = _run(['ssid', 'Example'], body=_search([NET] * 6, total=40), settings={'MAX_RESULTS': 4})
        self.assertEqual(asked[0]['params']['resultsPerPage'], 10)
        section = result['responses'][0]
        self.assertEqual((len(section['records']), section['preamble']),
                         (4, 'WiGLE networks with a name containing `Example` (4 of 40):'))

    def test_wigle_is_asked_for_at_most_a_hundred(self):
        _, _, asked = _run(['ssid', 'Example'], settings={'MAX_RESULTS': 500})
        self.assertEqual(asked[0]['params']['resultsPerPage'], 100)

    def test_a_location_outside_the_globe_or_not_a_number_is_left_out(self):
        for lat, lon in ((95.0, 4.9), (52.3, 'x'), (True, 4.9), (None, None)):
            with self.subTest(lat=lat, lon=lon):
                result, _, _ = _run(['ssid', 'Example'], body=_search([dict(NET, trilat=lat, trilong=lon)]))
                self.assertEqual(_fields(result['responses'][0])[4], ('Location', '', None))

    def test_the_name_in_the_preamble_is_cleaned(self):
        _, text, _ = _run(['ssid', 'a`b|c'])
        self.assertIn('WiGLE networks with a name containing `a b c` (1):', text)

    def test_nothing_found(self):
        _, text, _ = _run(['ssid', 'Example'], body=_search([]))
        self.assertEqual(text, 'WiGLE has no networks named like `Example`.')


class DetailTests(unittest.TestCase):
    def test_a_mac_address_gets_the_access_points_record(self):
        record = dict(NET, locationData=[{'latitude': 52.3676, 'longitude': 4.9041}] * 3)
        result, _, asked = _run(['00-00-5e-00-53-01'], body=_detail(record))
        self.assertEqual((asked[0]['url'], asked[0]['params']), (BASE + 'network/detail', {'netid': '00:00:5E:00:53:01'}))
        self.assertEqual(validate_structured(result), [])
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']), ('WiGLE record for BSSID `00:00:5E:00:53:01`:', 'kv'))
        self.assertEqual(_fields(section), [
            ('BSSID', '00:00:5E:00:53:01', 'mac-addr'), ('SSID', 'ExampleNet', None), ('Type', 'infra', None),
            ('Encryption', 'wpa2', None), ('Channel', 6, None), ('Frequency (MHz)', 2437, None),
            ('First seen', '2026-01-01', None), ('Last seen', '2026-12-01', None),
            ('Address', 'Example Street 1, 1000 AA Amsterdam, NH, NL', None), ('Location', '52.36760,4.90410', None),
            ('Map', '[OpenStreetMap](https://www.openstreetmap.org/?mlat=52.36760&mlon=4.90410#map=18/52.36760/4.90410)',
             'x-mb:markdown'),
            ('Observations', 3, None)])

    def test_the_compact_form_and_the_subcommand(self):
        for params in (['bssid', '00005e005301'], ['BSSID', '00:00:5E:00:53:01']):
            with self.subTest(params=params):
                _, _, asked = _run(params, body=_detail(NET))
                self.assertEqual(asked[0]['params'], {'netid': '00:00:5E:00:53:01'})

    def test_no_map_without_a_location(self):
        result, _, _ = _run(['00:00:5E:00:53:01'], body=_detail(dict(NET, trilat=None, trilong=None)))
        self.assertNotIn('Map', [name for name, _, _ in _fields(result['responses'][0])])

    def test_no_record(self):
        for status, body in ((404, {'success': False, 'message': 'no records'}), (200, _detail(None)),
                             (200, {'success': True, 'results': None})):
            with self.subTest(status=status, body=body):
                _, text, _ = _run(['00:00:5E:00:53:01'], status=status, body=body)
                self.assertEqual(text, 'WiGLE has no record for BSSID `00:00:5E:00:53:01`.')


class RefusalTests(unittest.TestCase):
    def test_wigles_own_message_is_shown_cleaned(self):
        for status in (200, 429):
            with self.subTest(status=status):
                _, text, _ = _run(['ssid', 'Example'], status=status,
                                  body={'success': False, 'message': 'too `many`|\nqueries'})
                self.assertEqual(text, 'WiGLE refused the request: `too  many  queries`.')

    def test_a_status_without_a_message(self):
        for status, expected in ((401, 'WiGLE: authentication failed — check `name` / `token`.'),
                                 (402, 'WiGLE: the account has no balance for a commercial query (HTTP 402).'),
                                 (429, 'WiGLE: too many queries today (HTTP 429).'),
                                 (503, 'WiGLE returned HTTP 503.')):
            with self.subTest(status=status):
                _, text, _ = _run(['ssid', 'Example'], status=status, body='<html>')
                self.assertEqual(text, expected)

    def test_an_answer_that_is_no_json_object(self):
        for body in ('<html>', ['list']):
            with self.subTest(body=body):
                _, text, _ = _run(['ssid', 'Example'], body=body)
                self.assertEqual(text, 'WiGLE: unrecognised response shape.')

    def test_a_failed_request_is_logged_and_said(self):
        logs = []
        _, text, _ = _run(['ssid', 'Example'], body=harness._RequestException('boom'), logs=logs)
        self.assertEqual(text, 'The WiGLE lookup failed; see the bot log for details.')
        self.assertTrue(logs and logs[0].startswith('ERROR:MatterBot:wigle request failed'))

    def test_no_request_without_credentials_or_a_valid_value(self):
        unset = 'WiGLE is not configured. Set `name` and `token` in `settings.py` (https://wigle.net/).'
        for params, name, token, expected in (
                (['ssid', 'Example'], '<your-wigle-api-name-here>', 'wg-token-123', unset),
                (['ssid', 'Example'], 'wg-name', '<your-wigle-api-token-here>', unset),
                (['ssid', 'Example'], 'wg-name', None, unset),
                ([], 'wg-name', 'wg-token-123', 'Usage: `@wigle [ssid|bssid] <value>`.'),
                (['bssid', 'zz:zz'], 'wg-name', 'wg-token-123', 'WiGLE bssid takes a MAC address.'),
                (['ssid', 'x' * 33], 'wg-name', 'wg-token-123', 'WiGLE ssid takes a network name of 1 to 32 characters.')):
            with self.subTest(params=params[:1], name=name, token=token):
                _, text, asked = _run(params, name=name, token=token)
                self.assertEqual((text, asked), (expected, []))


if __name__ == '__main__':
    unittest.main()
