"""shodan shows a host, a search, a count and the account as cards, with a reply for every failed lookup."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402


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

    @property
    def content(self):
        return b'not json' if isinstance(self._payload, Exception) else json.dumps(self._payload).encode()


def _run(params, answer=None, status=200, keys=('k1',), max_pages=None, logged=None):
    """(the result, the requests as (path, params)). `answer` is a payload, or a function of the request's params."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.shodan.command')
        command.settings.APIURL['shodan']['key'] = list(keys)
        if max_pages is not None:
            command.settings.MAX_PAGES = max_pages
        asked = []

        def get(url, params=None, **kwargs):
            asked.append((url.replace('https://api.shodan.io', ''), dict(params or {})))
            payload = answer(params) if callable(answer) else answer
            if isinstance(payload, BaseException) and not isinstance(payload, ValueError):
                raise payload
            return _Answer(status, payload)

        command.requests.get = get
        if logged is not None:
            # The harness turns logging off; record what the module logs instead.
            command.log = type('Log', (), {'exception': staticmethod(lambda message, *a: logged.append(message))})()
        return command.process('@shodan', 'soc', 'alice', list(params), [], None), asked


def _text(result):
    return '\n'.join(message['text'] for message in to_legacy(result)['messages'])


def _fields(section, row=0):
    return {field['name']: field['value'] for field in section['records'][row]['fields']}


def _field(section, name, row=0):
    return next(field for field in section['records'][row]['fields'] if field['name'] == name)


def _banner(port, transport='tcp', module='https', **extra):
    banner = {'_shodan': {'module': module}, 'port': port, 'transport': transport, 'data': 'HTTP/1.1 200 OK\r\n',
              'hostnames': ['www.example.com'], 'ip_str': '192.0.2.10'}
    banner.update(extra)
    return banner


def _host(**extra):
    answer = {'ip_str': '192.0.2.10', 'hostnames': ['www.example.com', 'mail.example.com'], 'domains': ['example.com'],
              'org': 'Example Org', 'isp': 'Example ISP', 'asn': 'AS64496', 'country_code': 'NL',
              'country_name': 'Netherlands', 'city': 'Example City', 'ports': [443, 53], 'tags': [],
              'last_update': '2026-12-01T00:00:00.000000',
              'data': [_banner(443), _banner(53, 'udp', 'dns-udp', data='\nRecursion: enabled')]}
    answer.update(extra)
    return answer


class RequestTests(unittest.TestCase):
    def test_a_bare_address_is_a_host_lookup_with_the_key_as_a_parameter(self):
        _, asked = _run(['192.0.2.10'], _host())
        self.assertEqual(asked, [('/shodan/host/192.0.2.10', {'key': 'k1'})])

    def test_an_address_with_any_port_or_brackets(self):
        for value in ('192.0.2.10:8080', '192.0.2.10:443', '192.0.2[.]10', '`192.0.2.10`'):
            with self.subTest(value=value):
                self.assertEqual(_run([value], _host())[1][0][0], '/shodan/host/192.0.2.10')

    def test_a_bare_name_is_a_free_text_search_for_it(self):
        _, asked = _run(['WWW.Example.COM'], {'matches': [], 'total': 0})
        self.assertEqual(asked, [('/shodan/host/search', {'query': 'www.example.com', 'key': 'k1'})])

    def test_the_subcommands_still_work(self):
        self.assertEqual(_run(['ip', '192.0.2.10'], _host())[1][0][0], '/shodan/host/192.0.2.10')
        self.assertEqual(_run(['host', 'example.com'], {'matches': []})[1][0][0], '/shodan/host/search')
        self.assertEqual(_run(['credits'], {})[1][0][0], '/api-info')
        self.assertEqual(_run(['account'], {})[1][0][0], '/api-info')

    def test_without_a_key_nothing_is_sent(self):
        for keys in ((), ('<your-api-key-here>', '<another-api-key>')):
            with self.subTest(keys=keys):
                result, asked = _run(['192.0.2.10'], _host(), keys=keys)
                self.assertEqual(asked, [])
                self.assertEqual(_text(result), 'Shodan is not configured. Set `key` in `settings.py`.')

    def test_anything_else_gets_the_usage(self):
        for params in ([], ['hello'], ['2001:db8::1'], ['fe80::1%x']):
            with self.subTest(params=params):
                result, asked = _run(params, _host())
                self.assertEqual(asked, [])
                self.assertIn('give an IPv4 address, a host name, or one of', _text(result))

    def test_a_subcommand_without_its_value(self):
        self.assertEqual(_text(_run(['ip', 'example.com'], _host())[0]), 'Shodan `ip`: give an IPv4 address.')
        self.assertEqual(_text(_run(['host', '192.0.2.10/'], _host())[0]), 'Shodan `host`: give a host name.')


class HostTests(unittest.TestCase):
    def test_the_host_record(self):
        result, _ = _run(['192.0.2.10'], _host())
        first = result['responses'][0]
        self.assertEqual(first['preamble'], 'Shodan host record for `192.0.2.10`:')
        names = [(field['name'], field['value'], field.get('stixtype')) for field in first['records'][0]['fields']]
        self.assertEqual(names[:4], [('IP Address', '192.0.2.10', 'ipv4-addr'), ('Hostname', 'www.example.com', 'domain-name'),
                                     ('Hostname', 'mail.example.com', 'domain-name'), ('Domain', 'example.com', 'domain-name')])
        fields = _fields(first)
        self.assertEqual((fields['Organisation'], fields['ASN'], fields['Ports'], fields['City']),
                         ('Example Org', 'AS64496', '53, 443', 'Example City'))
        self.assertEqual(fields['Country'], ':flag-nl: `Netherlands`')
        self.assertNotIn('tone', first)

    def test_the_services_by_port_without_the_hosts_names(self):
        result, _ = _run(['192.0.2.10'], _host())
        services = result['responses'][1]
        self.assertEqual(services['paragraph'], 'Services (2 of 2)')
        self.assertEqual([_fields(services, row)['Port'] for row in (0, 1)], ['53', '443'])
        self.assertEqual(list(_fields(services)), ['Port', 'Proto', 'Service', 'Product', 'TLS', 'Vulns', 'Banner'])

    def test_a_banners_vulnerabilities_are_its_vulns_object(self):
        vulns = {'CVE-2024-0002': {'verified': False, 'summary': 'x'}, 'CVE-2023-0001': {'verified': True, 'summary': 'y'}}
        result, _ = _run(['192.0.2.10'], _host(data=[_banner(443, vulns=vulns), _banner(80, opts={'vulns': ['CVE-2020-0001']})],
                                               vulns=['CVE-2019-0001']))
        services = result['responses'][1]
        self.assertEqual([_fields(services, row)['Vulns'] for row in (0, 1)], ['-', '2'])
        self.assertEqual(_fields(result['responses'][0])['Vulnerabilities'], 'CVE-2019-0001, CVE-2023-0001, CVE-2024-0002')
        self.assertEqual(result['responses'][0]['tone'], 'warning')

    def test_tls_is_the_versions_a_service_accepts(self):
        tls = [_banner(443, ssl={'versions': ['-SSLv3', 'TLSv1.2', 'TLSv1.3'], 'cipher': {'version': 'TLSv1/SSLv3'}}),
               _banner(8443, ssl={'cipher': {'version': 'TLSv1.2'}}), _banner(8444, ssl={}), _banner(80)]
        services = _run(['192.0.2.10'], _host(data=tls))[0]['responses'][1]
        self.assertEqual([_fields(services, row)['TLS'] for row in range(4)], ['-', 'TLSv1.2, TLSv1.3', 'TLSv1.2', 'yes'])

    def test_a_banner_without_opts_or_a_module(self):
        bare = {'port': 22, 'transport': 'tcp', 'data': 'SSH-2.0-OpenSSH_9.6', 'product': 'OpenSSH', 'version': '9.6'}
        fields = _fields(_run(['192.0.2.10'], _host(data=[bare]))[0]['responses'][1])
        self.assertEqual((fields['Service'], fields['Product'], fields['Banner']), ('-', 'OpenSSH 9.6', 'SSH-2.0-OpenSSH_9.6'))

    def test_a_long_banner_is_cut_on_one_line(self):
        fields = _fields(_run(['192.0.2.10'], _host(data=[_banner(80, data='a\r\nb\x00' + 'c' * 100)]))[0]['responses'][1])
        self.assertEqual(fields['Banner'], 'a b ' + 'c' * 56 + '…')

    def test_tags_colour_the_card(self):
        for tags, tone in ((['compromised'], 'danger'), (['C2'], 'danger'), (['malware', 'vpn'], 'danger'), (['cdn'], None)):
            with self.subTest(tags=tags):
                first = _run(['192.0.2.10'], _host(tags=tags))[0]['responses'][0]
                self.assertEqual(first.get('tone'), tone)
                self.assertEqual(_fields(first)['Tags'], ', '.join(sorted(tags)))
        first = _run(['192.0.2.10'], _host(data=[_banner(443, tags=['malware'])]))[0]['responses'][0]
        self.assertEqual(first['tone'], 'danger')

    def test_the_limits(self):
        banners = [_banner(port) for port in range(1, 21)]
        cves = [f'CVE-2024-{n:04d}' for n in range(30)]
        result, _ = _run(['192.0.2.10'], _host(data=banners, vulns=cves, hostnames=[f'h{n}.example.com' for n in range(12)]))
        services = result['responses'][1]
        self.assertEqual(services['paragraph'], 'Services (15 of 20)')
        self.assertEqual(len(services['records']), 15)
        self.assertEqual(services['raw_markdown'], '_The JSON file has the rest._')
        fields = result['responses'][0]['records'][0]['fields']
        self.assertEqual(len([field for field in fields if field['name'] == 'Hostname']), 10)
        self.assertTrue(_fields(result['responses'][0])['Vulnerabilities'].endswith('CVE-2024-0024 …(+5 more)'))

    def test_the_answer_is_attached(self):
        result, _ = _run(['192.0.2.10'], _host())
        [upload] = result['uploads']
        self.assertTrue(upload['filename'].startswith('shodan-ip-'))
        self.assertEqual(json.loads(upload['bytes'])['ip_str'], '192.0.2.10')

    def test_an_address_shodan_has_nothing_on_gets_no_reply(self):
        result, _ = _run(['192.0.2.10'], {'error': 'No information available for that IP.'}, status=404)
        self.assertEqual(result, {'messages': []})


class NameTests(unittest.TestCase):
    def test_the_banners_that_mention_a_name(self):
        matches = [_banner(443, hostnames=['www.example.com', 'a.example.com', 'b.example.com'], tags=['compromised']),
                   _banner(80, hostnames=[], ip_str='2001:db8::1')]
        result, _ = _run(['example.com'], {'matches': matches, 'total': 2})
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Shodan finds 2 banner(s) that mention `example.com`:')
        self.assertEqual((_field(section, 'IP Address')['stixtype'], _field(section, 'IP Address', 1)['stixtype']), ('ipv4-addr', 'ipv6-addr'))
        self.assertEqual(_field(section, 'Hostname'), {'name': 'Hostname', 'value': 'www.example.com (+2)', 'stixtype': 'domain-name'})
        self.assertEqual(_fields(section, 1)['Hostname'], '-')
        self.assertEqual(section['tone'], 'danger')
        self.assertNotIn('raw_markdown', section)

    def test_more_than_the_table_shows(self):
        result, _ = _run(['example.com'], {'matches': [_banner(port) for port in range(1, 21)], 'total': 250})
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Shodan finds 250 banner(s) that mention `example.com`, the first 15:')
        self.assertEqual(len(section['records']), 15)
        self.assertEqual(section['raw_markdown'], '_The JSON file has the first page of results._')

    def test_no_banner_no_reply(self):
        self.assertEqual(_run(['example.com'], {'matches': [], 'total': 0})[0], {'messages': []})


class CountTests(unittest.TestCase):
    def test_the_words_keep_their_order(self):
        result, asked = _run(['count', 'query:cobalt,strike,cobalt', 'filters:country:DE', 'facets:org,ip'],
                             {'matches': [], 'total': 12, 'facets': {'org': [{'count': 7, 'value': 'Example Org'}],
                                                                     'ip': [{'count': 2, 'value': '192.0.2.10'}]}})
        self.assertEqual(asked, [('/shodan/host/count', {'query': 'cobalt strike country:DE', 'facets': 'org,ip', 'key': 'k1'})])
        self.assertEqual(result['responses'][0]['preamble'],
                         'Shodan count for `cobalt strike`, filters `country:DE`, facets `org,ip`: 12 result(s).')
        self.assertEqual([section['paragraph'] for section in result['responses'][1:]], ['Grouped by org', 'Grouped by ip'])
        self.assertEqual(_field(result['responses'][2], 'Value')['stixtype'], 'ipv4-addr')
        self.assertNotIn('stixtype', _field(result['responses'][1], 'Value'))

    def test_a_facet_name_is_only_words(self):
        result, _ = _run(['count', 'query:x'], {'total': 1, 'facets': {'a`*b|c': [{'count': 1, 'value': 'v'}]}})
        self.assertEqual(result['responses'][1]['paragraph'], 'Grouped by abc')

    def test_nothing_to_count(self):
        result, asked = _run(['count', 'facets:org'], {})
        self.assertEqual(asked, [])
        self.assertIn('say what to count', _text(result))


def _pages(total, per_page=100):
    def answer(params):
        page = int(params.get('page', 1))
        start = (page - 1) * per_page
        return {'total': total, 'matches': [_banner(port) for port in range(start, min(total, start + per_page))]}
    return answer


class SearchTests(unittest.TestCase):
    def test_a_limit_reads_that_many_pages(self):
        result, asked = _run(['search', 'query:nginx', 'limit:250'], _pages(1000))
        self.assertEqual([params.get('page') for _, params in asked], [None, 2, 3])
        self.assertEqual(len(result['uploads']), 3)
        self.assertEqual(len(result['responses'][0]['records']), 15)
        self.assertEqual(result['responses'][0]['preamble'], 'Shodan search for `nginx`: 1000 result(s), the first 15:')
        self.assertEqual(result['responses'][0]['raw_markdown'], '_The JSON files hold the 3 pages read._')

    def test_no_more_pages_than_max_pages(self):
        result, asked = _run(['search', 'query:nginx', 'limit:100000'], _pages(100000), max_pages=4)
        self.assertEqual(len(asked), 4)
        self.assertIn('_Read 4 page(s) of 100, the most `MAX_PAGES` allows', result['responses'][0]['raw_markdown'])

    def test_a_short_page_is_the_last(self):
        _, asked = _run(['search', 'query:nginx', 'limit:500'], _pages(150))
        self.assertEqual(len(asked), 2)

    def test_a_page_that_fails_keeps_the_ones_read(self):
        def answer(params):
            return {'error': 'Insufficient query credits'} if params.get('page') == 2 else _pages(1000)(params)
        result, _ = _run(['search', 'query:nginx', 'limit:300'], answer)
        self.assertIn('_Page 2 was not read: Shodan refused page 2 of the search (HTTP 200): `Insufficient query credits`_',
                      result['responses'][0]['raw_markdown'])
        self.assertEqual(len(result['uploads']), 1)

    def test_a_bad_limit(self):
        for limit in ('limit:x', 'limit:0', 'limit:-5'):
            with self.subTest(limit=limit):
                result, asked = _run(['search', 'query:nginx', limit], _pages(10))
                self.assertEqual(asked, [])
                self.assertEqual(_text(result), 'Shodan `search`: the limit must be a whole number from 1.')

    def test_facets_and_no_matches(self):
        result, _ = _run(['search', 'query:nginx', 'facets:country'],
                         {'total': 0, 'matches': [], 'facets': {'country': [{'count': 3, 'value': 'NL'}]}})
        self.assertEqual(result['responses'][0], {'preamble': 'Shodan search for `nginx`, facets `country`: 0 result(s).'})
        self.assertEqual(result['responses'][1]['paragraph'], 'Grouped by country')


class CreditsTests(unittest.TestCase):
    def test_the_account(self):
        result, _ = _run(['credits'], {'plan': 'dev', 'query_credits': 90, 'scan_credits': 100, 'monitored_ips': 0,
                                       'unlocked_left': 90, 'https': False, 'telnet': True,
                                       'usage_limits': {'query_credits': 100, 'scan_credits': 100, 'monitored_ips': 16}})
        self.assertEqual(_fields(result['responses'][0]), {
            'Plan': 'dev', 'Query Credits': '90 of 100', 'Scan Credits': '100 of 100', 'Monitored IPs': '0 of 16',
            'Unlocks Left': '90', 'HTTPS': 'no', 'Telnet': 'yes'})


class FailureTests(unittest.TestCase):
    def test_every_failed_answer_gets_a_reply(self):
        for status, answer, expected in (
                (401, {'error': 'Invalid API key'}, 'Shodan refused the host lookup (HTTP 401): `Invalid API key`'),
                (200, {'error': 'a`b\nc'}, 'Shodan refused the host lookup (HTTP 200): `ab c`'),
                (500, ValueError('not JSON'), 'Shodan answered the host lookup with something that is not JSON (HTTP 500).'),
                (503, {'x': 1}, 'Shodan did not answer the host lookup (HTTP 503).'),
                (200, [], 'Shodan did not answer the host lookup (HTTP 200).')):
            with self.subTest(status=status, answer=answer):
                self.assertEqual(_text(_run(['192.0.2.10'], answer, status=status)[0]), expected)

    def test_an_exception_is_logged_not_shown(self):
        logged = []
        result, _ = _run(['192.0.2.10'], ConnectionError('https://api.shodan.io/?key=secret'), logged=logged)
        self.assertEqual(_text(result), 'The Shodan lookup failed; see the bot log for details.')
        self.assertEqual(logged, ['shodan module error'])


if __name__ == '__main__':
    unittest.main()
