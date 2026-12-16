"""greynoise shows what GreyNoise answered as a card, and says every failed lookup (#392)."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# GreyNoise's answers as quoted in the issue and as api.greynoise.io gave them on 2026-12-13.
RETIRED = {'message': 'This v2 endpoint has been deprecated. Please migrate to a supported replacement endpoint.'}
PONG = {'address': '203.0.113.9', 'message': 'pong', 'offering': 'community', 'plan': 'Community'}
SCANNER = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'greynoise' / 'v3-ip-scanner.json').read_text())
NOT_SEEN = {'ip': '8.8.8.8', 'noise': False, 'riot': False, 'message': 'IP not observed scanning the internet.'}


COMMUNITY = {'ip': '192.0.2.10', 'noise': True, 'riot': False, 'classification': 'malicious', 'name': 'unknown',
             'link': 'https://viz.greynoise.io/ip/192.0.2.10', 'last_seen': '2026-12-01', 'message': 'Success'}


def _run(params, status, payload, keys=True):
    """(the result, its text, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.greynoise.command')
        if keys:
            harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, None
        result = command.process('@greynoise', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), list(wire.calls)


def _fields(section):
    return [(field['name'], field['value'], field.get('group')) for field in section['records'][0]['fields']]


def _values(section):
    return {name: value for name, value, _ in _fields(section)}


class StatusTests(unittest.TestCase):
    def test_a_retired_address_is_said_with_greynoises_message(self):
        for sub in ('ipquick', 'riot', 'ipcontext'):
            with self.subTest(sub=sub):
                _, text, calls = _run([sub, '8.8.8.8'], 410, RETIRED)
                self.assertEqual(text, f'GreyNoise has retired the address the `{sub}` lookup uses (HTTP 410): '
                                       '`This v2 endpoint has been deprecated. Please migrate to a supported replacement endpoint.`')
                self.assertEqual(len(calls), 1)

    def test_a_refused_key_a_rate_limit_and_a_server_error(self):
        self.assertEqual(_run(['8.8.8.8'], 401, {'message': 'unauthorized'})[1],
                         'GreyNoise refused the `community` lookup for this API key (HTTP 401): `unauthorized`')
        self.assertEqual(_run(['similarity', '8.8.8.8'], 403, {'message': 'Forbidden'})[1],
                         'GreyNoise refused the `similarity` lookup for this API key (HTTP 403): `Forbidden`')
        self.assertEqual(_run(['8.8.8.8'], 429, {})[1], 'GreyNoise is rate-limiting this API key (HTTP 429).')
        self.assertEqual(_run(['8.8.8.8'], 502, ValueError('html'))[1], 'GreyNoise did not answer the `community` lookup (HTTP 502).')

    def test_an_answer_that_is_not_json_or_not_a_record(self):
        self.assertEqual(_run(['8.8.8.8'], 200, ValueError('html'))[1],
                         'GreyNoise answered the `community` lookup with something that is not JSON (HTTP 200).')
        self.assertEqual(_run(['ipcontext', '8.8.8.8'], 200, [])[1],
                         'GreyNoise answered the `ipcontext` lookup without a record (HTTP 200).')

    def test_an_address_greynoise_has_not_seen_is_an_answer(self):
        result, _, _ = _run(['8.8.8.8'], 404, NOT_SEEN)
        first = result['responses'][0]
        self.assertEqual(_values(first), {'IP Address': '8.8.8.8', 'Noise': 'no', 'RIOT': 'no', 'Message': 'IP not observed scanning the internet.'})
        self.assertNotIn('tone', first)
        self.assertEqual(_run(['ipcontext', '8.8.8.8'], 404, {})[1], 'GreyNoise has nothing on `8.8.8.8`.')

    def test_gnql_says_it_is_not_built(self):
        _, text, calls = _run(['gnql', 'last_seen:1d'], 200, {})
        self.assertEqual(text, 'GreyNoise `gnql` lookups are not implemented in this module.')
        self.assertEqual(calls, [])

    def test_an_exception_is_said_without_its_text(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.greynoise.command')
            harness._set_keys(command.settings)
            wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, {}, ConnectionError('key=secret')
            result = command.process('@greynoise', 'soc', 'alice', ['8.8.8.8'], [], None)
        self.assertEqual(result, {'messages': [{'text': 'The GreyNoise lookup failed; see the bot log for details.'}]})


class AddressTests(unittest.TestCase):
    def test_a_bare_address_is_a_community_lookup(self):
        # The path is percent-encoded as it was before the port: an IPv6 address's colons go as %3A.
        for typed, address in (('192.0.2.10', '192.0.2.10'), ('192.0.2[.]10', '192.0.2.10'), ('`2001:db8::1`', '2001%3Adb8%3A%3A1')):
            with self.subTest(typed=typed):
                _, _, calls = _run([typed], 200, COMMUNITY)
                self.assertEqual([c['url'] for c in calls], ['https://api.greynoise.io/v3/community/' + address])

    def test_a_query_type_in_capitals(self):
        _, _, calls = _run(['IPContext', '192.0.2.10'], 200, SCANNER)
        self.assertEqual([c['url'] for c in calls], ['https://api.greynoise.io/v3/ip/192.0.2.10'])

    def test_anything_else_is_not_sent(self):
        for params, expected in ((['example.com'], 'GreyNoise `community`: give an IP address.'),
                                 (['fe80::1%eth0'], 'GreyNoise `community`: give an IP address.'),
                                 (['ipcontext', 'fe80::1%`x`'], 'GreyNoise `ipcontext`: give an IP address.'),
                                 (['riot'], 'GreyNoise `riot`: give an IP address.'),
                                 ([], 'GreyNoise: give an IP address, or one of `community`, `ipcontext`, `ipquick`, `riot`, '
                                      '`gnql`, `gnqlstats`, `timeline`, `similarity`, `ping`.')):
            with self.subTest(params=params):
                _, text, calls = _run(params, 200, COMMUNITY)
                self.assertEqual((text, calls), (expected, []))


class CommunityTests(unittest.TestCase):
    def test_the_classification_name_last_seen_and_link_are_shown(self):
        result, _, _ = _run(['192.0.2.10'], 200, COMMUNITY)
        first = result['responses'][0]
        self.assertEqual(first['preamble'], 'GreyNoise community lookup for `192.0.2.10`:')
        self.assertEqual(_values(first), {'IP Address': '192.0.2.10', 'Noise': 'yes', 'RIOT': 'no', 'Classification': 'malicious',
                                          'Name': 'unknown', 'Last Seen': '2026-12-01', 'Message': 'Success',
                                          'Link': '[GreyNoise Visualizer](https://viz.greynoise.io/ip/192.0.2.10)'})
        self.assertEqual(first['records'][0]['fields'][0]['stixtype'], 'ipv4-addr')

    def test_the_classification_colours_the_card(self):
        for classification, tone in (('malicious', 'danger'), ('suspicious', 'warning'), ('benign', 'good'), ('Benign', 'good'), ('unknown', None)):
            with self.subTest(classification=classification):
                first = _run(['192.0.2.10'], 200, dict(COMMUNITY, classification=classification))[0]['responses'][0]
                self.assertEqual(first.get('tone'), tone)

    def test_only_a_visualizer_link_is_a_link(self):
        for link in ('https://example.com/x', 'https://viz.greynoise.io/ip/1) [x](https://example.com', 'javascript:alert(1)'):
            with self.subTest(link=link):
                self.assertNotIn('Link', _values(_run(['192.0.2.10'], 200, dict(COMMUNITY, link=link))[0]['responses'][0]))


class V3Tests(unittest.TestCase):
    """ipcontext, ipquick and riot read GET /v3/ip/<address>, with an answer recorded from the API."""

    def test_all_three_ask_the_v3_address(self):
        for sub in ('ipcontext', 'ipquick', 'riot'):
            _, _, calls = _run([sub, '162.243.114.228'], 200, SCANNER)
            self.assertEqual([c['url'] for c in calls], ['https://api.greynoise.io/v3/ip/162.243.114.228'])

    def test_ipcontext_shows_the_scanner_record(self):
        result, text, _ = _run(['ipcontext', '162.243.114.228'], 200, SCANNER)
        first, tags = result['responses'][:2]
        self.assertEqual(first['preamble'], 'GreyNoise `ipcontext` lookup for `162.243.114.228`:')
        self.assertEqual(first['tone'], 'danger')
        fields = _fields(first)
        for field in (('Noise', 'yes', 'Internet Scanner'), ('Classification', 'malicious', 'Internet Scanner'),
                      ('Last Seen', '2026-12-09', 'Internet Scanner'), ('Spoofable', 'no', 'Internet Scanner'),
                      ('ASN', 'AS14061', 'Network'), ('Organisation', 'DigitalOcean, LLC', 'Network'),
                      ('Country', ':flag-us: `United States`', 'Network'), ('City', 'Secaucus', 'Network'),
                      ('RIOT', 'not included in the plan of this API key', 'Business Service')):
            self.assertIn(field, fields)
        self.assertTrue(_values(first)['Target Countries'].startswith('Australia, Canada, Germany'))
        self.assertNotIn('First Seen', _values(first))        # empty in the answer: this key's plan leaves it out
        self.assertEqual(tags['paragraph'], 'Tags (3 of 3)')
        self.assertEqual([record['fields'][0]['value'] for record in tags['records']],
                         ['SonicWall SMA 1000 Server-side request forgery', 'Generic Path Traversal Attempt', 'Web Crawler'])
        self.assertEqual(tags['records'][0]['fields'][1:], [{'name': 'Intention', 'value': 'malicious'}, {'name': 'Category', 'value': 'activity'}])
        self.assertNotIn('None', text)

    def test_what_an_address_scanned(self):
        scanner = json.loads(json.dumps(SCANNER))
        raw = scanner['internet_scanner_intelligence']['raw_data']
        raw['scan'] = [{'port': 22, 'protocol': 'TCP'}, {'port': 443, 'protocol': 'TCP'}]
        raw['http']['path'] = ['/', '/.env']
        raw['ja3'] = [{'fingerprint': 'ABC', 'port': 443}, {'fingerprint': 'abc', 'port': 8443}]
        scanner['internet_scanner_intelligence']['cves'] = ['CVE-2024-0001']
        seen = _run(['ipcontext', '162.243.114.228'], 200, scanner)[0]['responses'][2]
        self.assertEqual(seen['paragraph'], 'Seen scanning')
        self.assertEqual(_values(seen), {'CVEs': 'CVE-2024-0001', 'Ports Scanned': '22/tcp, 443/tcp', 'Web Paths': '/, /.env', 'JA3': 'abc'})

    def test_ipquick_is_the_short_form(self):
        result, _, _ = _run(['ipquick', '162.243.114.228'], 200, SCANNER)
        self.assertEqual(len(result['responses']), 1)
        self.assertEqual([name for name, _, _ in _fields(result['responses'][0])], ['IP Address', 'Noise', 'Classification', 'RIOT'])

    def test_a_plan_without_riot_data_is_not_read_as_not_in_riot(self):
        for sub in ('ipcontext', 'ipquick', 'riot'):
            with self.subTest(sub=sub):
                self.assertEqual(_values(_run([sub, '162.243.114.228'], 200, SCANNER)[0]['responses'][0])['RIOT'],
                                 'not included in the plan of this API key')

    def test_riot_does_not_show_or_colour_by_the_scanner(self):
        first = _run(['riot', '162.243.114.228'], 200, SCANNER)[0]['responses'][0]
        self.assertNotIn('Noise', _values(first))
        self.assertNotIn('tone', first)

    def test_a_business_service_and_an_address_that_is_neither(self):
        # Built from the field names of the recorded answer; no such answer has been seen from the API.
        service = dict(SCANNER, business_service_intelligence={'found': True, 'name': 'Example Public DNS', 'category': 'public_dns',
                                                               'trust_level': '1', 'description': 'A resolver.'},
                       internet_scanner_intelligence={'found': False}, request_metadata={'restricted_fields': []})
        first = _run(['riot', '192.0.2.53'], 200, service)[0]['responses'][0]
        self.assertEqual(_values(first), {'IP Address': '162.243.114.228', 'RIOT': 'yes (benign)', 'Service': 'Example Public DNS',
                                          'Category': 'public_dns', 'Trust Level': '1', 'Description': 'A resolver.'})
        self.assertEqual(first['tone'], 'good')
        quick = _run(['ipquick', '192.0.2.53'], 200, service)[0]['responses'][0]
        self.assertEqual(_values(quick)['Noise'], 'no (not observed scanning the Internet)')
        self.assertNotIn('Description', _values(quick))
        neither = dict(service, business_service_intelligence={'found': False})
        self.assertEqual(_values(_run(['riot', '192.0.2.1'], 200, neither)[0]['responses'][0])['RIOT'], 'no')

    def test_many_tags(self):
        scanner = json.loads(json.dumps(SCANNER))
        scanner['internet_scanner_intelligence']['tags'] = [{'name': f'tag {n:02d}', 'intention': 'unknown'} for n in range(30)]
        tags = _run(['ipcontext', '162.243.114.228'], 200, scanner)[0]['responses'][1]
        self.assertEqual((tags['paragraph'], len(tags['records'])), ('Tags (25 of 30)', 25))
        self.assertEqual(tags['raw_markdown'], '_GreyNoise lists more tags for this address._')


class PingTests(unittest.TestCase):
    def test_ping_shows_the_offering_and_the_plan(self):
        result, _, _ = _run(['ping'], 200, PONG)
        self.assertEqual(_values(result['responses'][0]), {'Offering': 'community', 'Plan': 'Community'})

    def test_an_older_answer_with_an_expiration_still_shows_it(self):
        result, _, _ = _run(['ping'], 200, {'message': 'pong', 'offering': 'enterprise', 'expiration': '2027-01-01'})
        self.assertEqual(_values(result['responses'][0]), {'Offering': 'enterprise', 'Expiration': '2027-01-01'})

    def test_an_answer_that_is_not_pong(self):
        self.assertEqual(_run(['ping'], 200, {'message': 'x'})[1], 'GreyNoise did not answer `ping` with `pong`.')


class TimelineTests(unittest.TestCase):
    def test_the_filters_go_in_the_query_string(self):
        _, text, calls = _run(['timeline', 'daily:days:7,limit:30', '192.0.2.10'], 200, {'activity': []})
        self.assertEqual([c['url'] for c in calls], ['https://api.greynoise.io/v3/noise/ips/192.0.2.10/daily-summary?days=7&limit=30'])
        self.assertEqual(text, 'GreyNoise timeline rendering is not yet implemented in this module.')

    def test_a_timeline_needs_a_kind_and_an_address(self):
        for params in (['timeline', 'weekly', '192.0.2.10'], ['timeline', 'daily'], ['timeline', 'daily', 'example.com']):
            with self.subTest(params=params):
                _, text, calls = _run(params, 200, {})
                self.assertEqual(calls, [])
                self.assertIn('GreyNoise `timeline`: give', text)


class KeyTests(unittest.TestCase):
    def test_without_a_key_it_says_it_is_not_configured(self):
        _, text, calls = _run(['8.8.8.8'], 200, NOT_SEEN, keys=False)
        self.assertIn('GreyNoise is not configured. Set `key` in `settings.py`', text)
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
