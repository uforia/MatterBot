"""iplocation shows IPLocation.net's answer as a card, and leaves `@geo` values that are no address to geolookup."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# IPLocation.net's answers, recorded on 2026-12-16. It answers HTTP 200 to an invalid value too.
GOOGLE = {'ip': '8.8.8.8', 'ip_number': '134744072', 'ip_version': 4, 'country_name': 'United States of America',
          'country_code2': 'US', 'isp': 'Google LLC', 'response_code': '200', 'response_message': 'OK'}
PRIVATE = {'ip': '10.0.0.1', 'ip_number': '167772161', 'ip_version': 4, 'country_name': '-', 'country_code2': '-',
           'isp': 'Private IP Address LAN', 'response_code': '200', 'response_message': 'OK'}
INVALID = {'ip': 'not-an-ip', 'ip_number': '', 'ip_version': '', 'country_name': '', 'country_code2': '', 'isp': '',
           'response_code': '400', 'response_message': 'Error: Invalid IP Address'}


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


def _run(params, answer=(200, GOOGLE), bind='@iplocation'):
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.iplocation.command')
        asked = []

        def get(url, **kwargs):
            asked.append(url)
            return _Answer(*answer)

        command.requests.get = get
        result = command.process(bind, 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(message['text'] for message in to_legacy(result)['messages']), asked


class LookupTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        _, text, asked = _run(['8.8.8.8'])
        self.assertEqual(asked, ['https://api.iplocation.net/?ip=8.8.8.8'])
        for row in ('| **Country** | :flag-us: `United States of America` |', '| **ISP** | `Google LLC` |', '| **IP Version** | `4` |'):
            self.assertIn(row, text)

    def test_a_private_address(self):
        text = _run(['10.0.0.1'], (200, PRIVATE))[1]
        self.assertIn('| **ISP** | `Private IP Address LAN` |', text)
        self.assertNotIn('Country', text)

    def test_what_the_answer_has(self):
        # On main, an answer without one of the three fields failed the lookup.
        text = _run(['8.8.8.8'], (200, {'ip': '8.8.8.8', 'isp': 'Google LLC', 'response_code': '200'}))[1]
        self.assertIn('| **ISP** | `Google LLC` |', text)
        self.assertEqual(_run(['8.8.8.8'], (200, {'response_code': '200'}))[1], 'IPLocation.net has no location for `8.8.8.8`.')


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for answer, expected in (
                ((200, INVALID), 'IPLocation.net: `Error: Invalid IP Address` for `8.8.8.8`.'),
                ((500, {}), 'IPLocation.net answered HTTP 500 to the lookup of `8.8.8.8`.'),
                ((200, ValueError('x')), 'IPLocation.net sent no JSON for `8.8.8.8`.')):
            with self.subTest(answer=answer):
                self.assertEqual(_run(['8.8.8.8'], answer)[1], expected)

    def test_what_is_not_an_address(self):
        # On main an address with a port was sent as it was, and IPLocation.net's error shown as an empty table.
        for value in ('192.0.2.1:80', 'fe80::1%eth0', 'hello`@here'):
            with self.subTest(value=value):
                result, text, asked = _run([value])
                self.assertEqual(asked, [])
                self.assertTrue(text.startswith('IPLocation: `') and text.endswith('` is not an IP address.'), text)
                self.assertNotIn('`@', text.replace('`hello@here`', ''))

    def test_geo_values_are_geolookups(self):
        # `@geo` is geolookup's bind too: a latitude and longitude get no reply from this module.
        for bind in ('@geo', '@geolookup'):
            with self.subTest(bind=bind):
                self.assertEqual(_run(['52.3731', '4.8926'], bind=bind)[0:3:2], ({'messages': []}, []))
        self.assertEqual(_run(['8.8.8.8'], bind='@geo')[2], ['https://api.iplocation.net/?ip=8.8.8.8'])


if __name__ == '__main__':
    unittest.main()
