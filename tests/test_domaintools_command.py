"""domaintools profiles a domain, lists the domains on an IP address, and keeps its key in a header."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

# Built from the field shapes in the DomainTools documentation (Iris Investigate
# quickstart and Iris Enrich guide). Not a recorded answer: that takes an account.
DOMAIN = {
    'domain': 'example.com',
    'whois_url': 'https://whois.domaintools.com/example.com',
    'adsense': {'value': '', 'count': 0},
    'active': True,
    'domain_risk': {'risk_score': 0, 'components': [{'name': 'zerolist', 'risk_score': 0}]},
    'create_date': {'value': '1998-08-02', 'count': 3},
    'expiration_date': {'value': '2027-08-01', 'count': 2},
    'registrar': {'value': 'ENOM, INC.', 'count': 100},
    'ip': [{'address': {'value': '192.0.2.20', 'count': 5}, 'country_code': {'value': 'us'},
            'isp': {'value': 'Example Hosting Inc.'}},
           {'address': {'value': '192.0.2.21', 'count': 5}, 'country_code': {'value': 'us'},
            'isp': {'value': 'Example Hosting Inc.'}}],
    'name_server': [{'host': {'value': 'ns1.example.net'}, 'domain': {'value': 'example.net'}},
                    {'host': {'value': 'ns2.example.net'}, 'domain': {'value': 'example.net'}}],
}


def _answer(results, **extra):
    return {'response': dict({'limit_exceeded': False, 'has_more_results': False, 'message': 'Enjoy your data.',
                              'results_count': len(results), 'total_count': len(results),
                              'results': results}, **extra)}


def _run(value, payload=None, status=200, settings=None):
    """process([value]) with the API answering `payload`. Returns (reply text, requests sent)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.domaintools.command')
        harness._set_keys(command.settings)
        for name, setting in (settings or {}).items():
            setattr(command.settings, name, setting)
        return harness._call(command.process, '@domaintools', wire, value, status=status, payload=payload)[:2]


class DomainTests(unittest.TestCase):
    def test_a_domain_is_looked_up_by_the_domain_parameter(self):
        _, calls = _run('example.com', _answer([DOMAIN]))
        self.assertEqual([call['url'] for call in calls], ['https://api.domaintools.com/v1/iris-investigate/'])
        self.assertEqual(calls[0]['params'], '{"domain": "example.com"}')

    def test_the_profile_shows_risk_registration_and_hosting(self):
        text, _ = _run('example.com', _answer([DOMAIN]))
        for expected in ('| **Domain** | `example[.]com` |', '| **Risk score** | `0` |',
                         '| **Risk components** | `zerolist 0` |', '| **Active** | `Yes` |',
                         '| **Created** | `1998-08-02` |', '| **Expires** | `2027-08-01` |',
                         '| **Registrar** | `ENOM, INC.` |',
                         '| **IP address** | `192[.]0.2.20` |', '| **IP address** | `192[.]0.2.21` |',
                         '| **Hosting** | `Example Hosting Inc.` |', '| **Country** | `us` |',
                         '| **Name servers** | `ns1.example.net, ns2.example.net` |'):
            self.assertIn(expected, text)

    def test_a_field_the_answer_lacks_gets_no_row(self):
        text, _ = _run('example.com', _answer([DOMAIN]))
        for absent in ('**Mail servers**', '**Tags**', '**Registrant**', '**First seen**'):
            self.assertNotIn(absent, text)

    def test_a_risk_component_without_a_score_is_named_alone(self):
        risk = {'risk_score': 70, 'components': [{'name': 'proximity'}, {'name': 'threat_profile', 'risk_score': 70}]}
        text, _ = _run('example.com', _answer([dict(DOMAIN, domain_risk=risk)]))
        self.assertIn('| **Risk components** | `proximity, threat_profile 70` |', text)

    def test_a_risk_score_of_zero_is_a_score(self):
        text, _ = _run('example.com', _answer([dict(DOMAIN, domain_risk={'risk_score': 0})]))
        self.assertIn('| **Risk score** | `0` |', text)

    def test_long_lists_are_cut_to_max_items(self):
        text, _ = _run('example.com', _answer([DOMAIN]), settings={'MAX_ITEMS': 1})
        self.assertIn('192[.]0.2.20', text)
        self.assertNotIn('192[.]0.2.21', text)
        self.assertNotIn('ns2.example.net', text)

    def test_a_domain_without_a_record_says_so(self):
        self.assertEqual(_run('example.com', {}, 404)[0], 'DomainTools has no record of `example.com`.')
        self.assertEqual(_run('www.example.com', _answer([]))[0],
                         'DomainTools has no record of `www.example.com`. '
                         'It looks up registered domains, not hostnames below them.')
        self.assertEqual(_run('198.51.100.112', _answer([]))[0], 'DomainTools has no record of `198.51.100.112`.')


class AddressTests(unittest.TestCase):
    HOSTED = [dict(DOMAIN, domain='low.example', domain_risk={'risk_score': 3}),
              dict(DOMAIN, domain='high.example', domain_risk={'risk_score': 97}),
              {'domain': 'unscored.example'}]

    def test_an_address_is_looked_up_by_the_ip_parameter_highest_risk_first(self):
        # Sorted by DomainTools, so the page holds the highest scores of all the domains (Iris docs: Sorting Results).
        _, calls = _run('198.51.100.112', _answer(self.HOSTED), settings={'ENTRIES': 7})
        self.assertEqual(calls[0]['params'],
                         '{"ip": "198.51.100.112", "sort_by": "risk_score", "sort_direction": "dsc", "page_size": 7}')
        for entries, page_size in ((900, 500), (0, 1)):
            _, calls = _run('198.51.100.112', _answer(self.HOSTED), settings={'ENTRIES': entries})
            self.assertIn('"page_size": %d}' % page_size, calls[0]['params'])

    def test_the_domains_are_listed_highest_risk_first(self):
        text, _ = _run('198.51.100.112', _answer(self.HOSTED, total_count=40))
        self.assertIn('3 shown of 40', text)
        self.assertIn('| `high[.]example` | `97` | `1998-08-02` | `ENOM, INC.` |', text)
        self.assertIn('| `unscored[.]example` | - | - | - |', text)
        self.assertLess(text.index('high[.]example'), text.index('low[.]example'))
        self.assertLess(text.index('low[.]example'), text.index('unscored[.]example'))

    def test_the_list_is_cut_to_entries(self):
        text, _ = _run('198.51.100.112', _answer(self.HOSTED), settings={'ENTRIES': 1})
        self.assertIn('high[.]example', text)
        self.assertNotIn('low[.]example', text)

    def test_more_than_ten_thousand_matches_is_said(self):
        # Iris docs, Query limits: HTTP 200, with the error in the response and no results.
        answer = {'response': {'error': {'code': 413, 'message': 'More than 10000 matched - you may need to refine your query.'},
                               'limit_exceeded': True, 'has_more_results': True, 'missing_domains': []}}
        self.assertEqual(_run('198.51.100.112', answer)[0],
                         'More than 10,000 domains match `198.51.100.112`, so DomainTools returns none of them.')


class RequestTests(unittest.TestCase):
    def test_the_key_is_in_a_header_and_no_redirect_is_followed(self):
        _, calls = _run('example.com', _answer([DOMAIN]))
        self.assertIn('"X-Api-Key": "%s"' % harness.SENTINEL, calls[0]['carried'])
        self.assertNotIn(harness.SENTINEL, calls[0]['url'] + calls[0]['params'])
        self.assertIs(calls[0]['allow_redirects'], False)

    def test_only_a_domain_or_an_ipv4_address_is_looked_up(self):
        for value in ('2001:4860:4860::8888', 'https://example.com/a', 'd41d8cd98f00b204e9800998ecf8427e',
                      '8.8.8.0/24', 'hello'):
            with self.subTest(value=value):
                text, calls = _run(value, _answer([DOMAIN]))
                self.assertEqual(calls, [])
                self.assertEqual(text, 'You must specify a domain or an IPv4 address!')

    def test_without_a_key_nothing_is_asked(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.domaintools.command')
            text, calls = harness._call(command.process, '@domaintools', wire, 'example.com', status=200, payload={})[:2]
        self.assertEqual((text, calls), ('DomainTools is not configured. Set `key` in `settings.py`.', []))

    def test_domaintools_own_message_is_shown(self):
        answer = {'error': {'code': 400, 'message': 'Invalid `ip` | parameter'}, 'resources': {'support': 'https://docs.domaintools.com'}}
        self.assertEqual(_run('example.com', answer, 400)[0], 'DomainTools answered with HTTP 400: `Invalid  ip    parameter`')
        self.assertEqual(_run('example.com', ['x'], 400)[0], 'Failed DomainTools lookup, try again later ...')

    def test_a_refused_key_and_a_reached_limit_are_told_apart(self):
        for status in (401, 403):
            self.assertIn('refused the API key', _run('example.com', {}, status)[0])
        for status in (429, 503):
            self.assertIn('try again later', _run('example.com', {}, status)[0])

    def test_an_answer_without_results_is_a_failed_lookup(self):
        for payload in ({}, {'response': {}}, {'response': {'results': 'x'}}, [], {'error': {'code': 400}}):
            with self.subTest(payload=payload):
                self.assertEqual(_run('example.com', payload)[0], 'Failed DomainTools lookup, try again later ...')

    def test_it_is_not_bound_to_ioc_by_default(self):
        with harness._isolated(REPO_ROOT):
            command = importlib.import_module('commands.domaintools.command')
            self.assertNotIn('@ioc', command.settings.BINDS)


if __name__ == '__main__':
    unittest.main()
