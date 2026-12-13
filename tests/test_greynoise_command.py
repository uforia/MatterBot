"""greynoise says what GreyNoise answered; a retired address and `ping` posted nothing or failed (#392)."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

# GreyNoise's answers as quoted in the issue and as api.greynoise.io gave them on 2026-12-13.
RETIRED = {'message': 'This v2 endpoint has been deprecated. Please migrate to a supported replacement endpoint.'}
PONG = {'address': '203.0.113.9', 'message': 'pong', 'offering': 'community', 'plan': 'Community'}
SCANNER = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'greynoise' / 'v3-ip-scanner.json').read_text())
NOT_SEEN = {'ip': '8.8.8.8', 'noise': False, 'riot': False, 'message': 'IP not observed scanning the internet.'}


def _run(params, status, payload, keys=True):
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.greynoise.command')
        if keys:
            harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@greynoise', 'soc', 'alice', list(params), [], None)
        return '\n'.join(m['text'] for m in result['messages']), list(wire.calls)


class StatusTests(unittest.TestCase):
    def test_a_retired_address_is_said_with_greynoises_message(self):
        for sub in ('ipquick', 'riot', 'ipcontext'):
            with self.subTest(sub=sub):
                text, calls = _run([sub, '8.8.8.8'], 410, RETIRED)
                self.assertEqual(text, f'GreyNoise has retired the address the `{sub}` lookup uses (HTTP 410): '
                                       '`This v2 endpoint has been deprecated. Please migrate to a supported replacement endpoint.`')
                self.assertEqual(len(calls), 1)

    def test_a_refused_key_a_rate_limit_and_a_server_error(self):
        self.assertEqual(_run(['8.8.8.8'], 401, {'message': 'unauthorized'})[0],
                         'GreyNoise refused the `community` lookup for this API key (HTTP 401): `unauthorized`')
        self.assertEqual(_run(['similarity', '8.8.8.8'], 403, {'message': 'Forbidden'})[0],
                         'GreyNoise refused the `similarity` lookup for this API key (HTTP 403): `Forbidden`')
        self.assertEqual(_run(['8.8.8.8'], 429, {})[0], 'GreyNoise is rate-limiting this API key (HTTP 429).')
        self.assertEqual(_run(['8.8.8.8'], 502, ValueError('html'))[0], 'GreyNoise did not answer the `community` lookup (HTTP 502).')

    def test_an_address_greynoise_has_not_seen_is_an_answer(self):
        text, _ = _run(['8.8.8.8'], 404, NOT_SEEN)
        self.assertIn('| **Context** | `IP not observed scanning the internet.` |', text)

    def test_gnql_says_it_is_not_built(self):
        text, calls = _run(['gnql', 'last_seen:1d'], 200, {})
        self.assertEqual(text, 'GreyNoise `gnql` lookups are not implemented in this module.')
        self.assertEqual(calls, [])


class V3Tests(unittest.TestCase):
    """ipcontext, ipquick and riot read GET /v3/ip/<address>, with an answer recorded from the API."""

    def test_all_three_ask_the_v3_address(self):
        for sub in ('ipcontext', 'ipquick', 'riot'):
            _, calls = _run([sub, '162.243.114.228'], 200, SCANNER)
            self.assertEqual([c['url'] for c in calls], ['https://api.greynoise.io/v3/ip/162.243.114.228'])

    def test_ipcontext_shows_the_scanner_record(self):
        text, _ = _run(['ipcontext', '162.243.114.228'], 200, SCANNER)
        for row in ('| **IP Address** | `162.243.114.228` |', '| **Noise** | `Yes` |', '| **Classification** | `malicious` |',
                    '| **Last Seen** | `2026-12-09` |', '| **Spoofable** | `No` |', '| **ASN** | `AS14061` |',
                    '| **Organisation** | `DigitalOcean, LLC` |', '| **Origin Country** | :flag-us: `Secaucus` |',
                    '`SonicWall SMA 1000 Server-side request forgery` (malicious)', '`Web Crawler` (unknown)',
                    ':flag-au: :flag-ca: :flag-de:'):
            self.assertIn(row, text)
        self.assertNotIn('First Seen', text)        # empty in the answer: this key's plan leaves it out
        self.assertNotIn('None', text)

    def test_ipquick_is_the_short_form(self):
        text, _ = _run(['ipquick', '162.243.114.228'], 200, SCANNER)
        self.assertIn('| **Noise** | `Yes` |', text)
        self.assertIn('| **Classification** | `malicious` |', text)
        self.assertNotIn('Behaviour', text)

    def test_a_plan_without_riot_data_is_not_read_as_not_in_riot(self):
        for sub in ('ipcontext', 'ipquick', 'riot'):
            text, _ = _run([sub, '162.243.114.228'], 200, SCANNER)
            self.assertIn('| **RIOT** | `not included in the plan of this API key` |', text)
            self.assertNotIn('not in RIOT', text)

    def test_a_business_service_and_an_address_that_is_neither(self):
        # Built from the field names of the recorded answer; no such answer has been seen from the API.
        service = dict(SCANNER, business_service_intelligence={'found': True, 'name': 'Google Public DNS', 'category': 'public_dns',
                                                               'trust_level': '1', 'description': 'A resolver.'},
                       internet_scanner_intelligence={'found': False}, request_metadata={'restricted_fields': []})
        text, _ = _run(['riot', '8.8.8.8'], 200, service)
        self.assertIn('| **RIOT** | :white_check_mark: `(benign)` |', text)
        self.assertIn('| **Service** | `Google Public DNS` |', text)
        self.assertIn('| **Noise** | `No` (not observed scanning the Internet) |', _run(['ipquick', '8.8.8.8'], 200, service)[0])
        neither = dict(service, business_service_intelligence={'found': False})
        self.assertIn('| **RIOT** | :x: `(not in RIOT)` |', _run(['riot', '192.0.2.1'], 200, neither)[0])

    def test_text_from_greynoise_cannot_break_the_table(self):
        hostile = json.loads(json.dumps(SCANNER))
        hostile['internet_scanner_intelligence']['actor'] = 'a` | b\n| c'
        text, _ = _run(['ipcontext', '162.243.114.228'], 200, hostile)
        self.assertIn('| **Actor** | `a    b   c` |', text)


class PingTests(unittest.TestCase):
    def test_ping_shows_the_offering_and_the_plan(self):
        text, _ = _run(['ping'], 200, PONG)
        self.assertIn('| **Offering** | `community` |', text)
        self.assertIn('| **Plan** | `Community` |', text)
        self.assertNotIn('Expiration', text)
        self.assertNotIn('failed', text)

    def test_an_older_answer_with_an_expiration_still_shows_it(self):
        text, _ = _run(['ping'], 200, {'message': 'pong', 'offering': 'enterprise', 'expiration': '2027-01-01'})
        self.assertIn('| **Expiration** | `2027-01-01` |', text)


class KeyTests(unittest.TestCase):
    def test_without_a_key_it_says_it_is_not_configured(self):
        text, calls = _run(['8.8.8.8'], 200, NOT_SEEN, keys=False)
        self.assertIn('GreyNoise is not configured. Set `key` in `settings.py`', text)
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
