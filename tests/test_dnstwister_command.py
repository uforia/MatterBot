"""dnstwister checks the lookalikes dnstwister.report generates, and says how many it checked.

The module makes one request to generate the lookalikes and two for each lookalike
it checks, so the one-answer-for-every-request harness in
test_command_output_safety.py cannot drive it. These tests answer each URL on its own
and cover the same ground: hostile text in every field, each failure shape, and no
request for anything but a domain.
"""

import logging
import re
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from test_command_input_handling import _Isolated  # noqa: E402

API = 'https://dnstwister.report/api/'
URL_RE = re.compile(r'^https://dnstwister\.report/api/(fuzz|ip|mx)/[0-9a-f]+$')
QUERY = 'example.com'


def _hex(domain):
    return domain.encode('ascii').hex()


def _urls(domain):
    h = _hex(domain)
    return {'fuzz_url': API + 'fuzz/' + h, 'has_mx_url': API + 'mx/' + h,
            'parked_score_url': API + 'parked/' + h, 'resolve_ip_url': API + 'ip/' + h}


# Shapes as the live API returned them on 2026-12-12. 12 of the 298 lookalikes of
# example.com came without a fuzzer, like login-example.com here.
def _entry(domain, fuzzer=None):
    entry = dict(domain=domain, domain_as_hexadecimal=_hex(domain), **_urls(domain))
    if fuzzer:
        entry['fuzzer'] = fuzzer
    return entry


def _fuzz(entries, query=QUERY):
    return dict(domain=query, domain_as_hexadecimal=_hex(query), fuzzy_domains=entries,
                url=API + 'fuzz/' + _hex(query),
                **{k: v for k, v in _urls(query).items() if k != 'fuzz_url'})


def _ip(domain, ip=False, error=False):
    # Every live address lookup on 2026-12-12 (example.com included) answered
    # error: true, ip: false; the shape with an address is the same with ip set.
    urls = {k: v for k, v in _urls(domain).items() if k != 'resolve_ip_url'}
    return dict(domain=domain, domain_as_hexadecimal=_hex(domain), error=error, ip=ip,
                url=API + 'ip/' + _hex(domain), **urls)


def _mx(domain, mx=False, error=False):
    urls = {k: v for k, v in _urls(domain).items() if k != 'has_mx_url'}
    return dict(domain=domain, domain_as_hexadecimal=_hex(domain), error=error, mx=mx,
                url=API + 'mx/' + _hex(domain), **urls)


ENTRIES = [_entry('example.com', 'Original'), _entry('dxample.com', 'Bitsquatting'),
           _entry('xn--xample-9ua.com', 'Homoglyph'), _entry('example.net', 'Common TLDs'),
           _entry('login-example.com')]
LOOKALIKES = ['dxample.com', 'xn--xample-9ua.com', 'example.net', 'login-example.com']
FUZZ_URL = API + 'fuzz/' + _hex(QUERY)

# The failure shapes test_command_output_safety.py tries, as (status, payload) or an exception.
FAILURES = (
    ('HTTP 400 with an error body', (400, {'error': {'message': 'Invalid value.'}})),
    ('HTTP 429', (429, {})),
    ('HTTP 500', (500, {})),
    ('HTTP 200 with an empty object', (200, {})),
    ('HTTP 200 with an error body', (200, {'error': {'message': 'Invalid value.'}})),
    ('HTTP 200 with a list', (200, [])),
    ('HTTP 200 with a body that is not JSON', (200, ValueError('Expecting value'))),
    ('the request raises', harness._RequestException(
        f'GET https://api.example/?key={harness.SENTINEL} {harness.EXCTEXT}')),
)


def _table(fuzz=None, ip=None, mx=None, domains=LOOKALIKES):
    """URL -> answer. A lookalike has no address and no mail server unless ip / mx say otherwise."""
    ip, mx = ip or {}, mx or {}
    table = {FUZZ_URL: (200, _fuzz(ENTRIES) if fuzz is None else fuzz)}
    for domain in domains:
        table[API + 'ip/' + _hex(domain)] = ip.get(domain, (200, _ip(domain)))
        table[API + 'mx/' + _hex(domain)] = mx.get(domain, (200, _mx(domain)))
    return table


def _answer_by_url(wire, table):
    """Make the harness's fake `requests` answer each URL from `table` (404 for any other)."""
    def request(method, url, headers=None, **kwargs):
        wire.calls.append({'url': str(url), 'kwargs': kwargs})
        answer = table.get(str(url), (404, {}))
        if callable(answer):
            answer = answer()
        if isinstance(answer, BaseException):
            raise answer
        return harness._Response(*answer)
    wire.request = request


def _run(table, params=(QUERY,), **settings):
    with _Isolated('dnstwister') as module:
        for name, value in settings.items():
            setattr(module.command.settings, name, value)
        _answer_by_url(module.wire, table)
        text, urls = module.run(*params)
        return text, urls, list(module.wire.calls)


def _rows(text):
    return [line for line in text.splitlines() if line.startswith('| `')]


class CheckTests(unittest.TestCase):
    def test_each_lookalike_is_checked_for_an_address_and_a_mail_server(self):
        text, urls, calls = _run(_table())
        expected = {API + endpoint + '/' + _hex(d) for d in LOOKALIKES for endpoint in ('ip', 'mx')}
        self.assertEqual(urls[0], FUZZ_URL)
        self.assertEqual(sorted(urls[1:]), sorted(expected))
        self.assertNotIn(API + 'ip/' + _hex(QUERY), urls)
        for call in calls:
            self.assertIs(call['kwargs'].get('allow_redirects'), False, call['url'])
            self.assertEqual(call['kwargs'].get('timeout'), (5, 10), call['url'])
        self.assertIn('Checked **4** of 4 lookalikes: 0 with an address or a mail server, 4 with neither.', text)
        self.assertEqual(_rows(text), [])

    def test_a_lookalike_with_an_address_or_a_mail_server_gets_a_row(self):
        table = _table(ip={'dxample.com': (200, _ip('dxample.com', ip='93.184.215.14'))},
                       mx={'example.net': (200, _mx('example.net', mx=True)),
                           'login-example.com': (200, _mx('login-example.com', mx=True))})
        text, _, _ = _run(table)
        self.assertTrue(text.startswith('**dnstwister.report**\n\nLookalikes of `example.com`:\n\n| Lookalike | Fuzzer | Address | Mail server |'))
        # The lookalikes and addresses are typed, so the renderer defangs them.
        self.assertEqual(_rows(text), [
            '| `dxample[.]com` | `Bitsquatting` | `93[.]184.215.14` | `no` |',
            '| `example[.]net` | `Common TLDs` | `no` | `yes` |',
            '| `login-example[.]com` | `-` | `no` | `yes` |',
        ])
        self.assertIn('Checked **4** of 4 lookalikes: 3 with an address or a mail server, 1 with neither.', text)
        self.assertNotIn('Not checked', text)

    def test_an_address_answer_that_says_error_is_a_failed_check_not_no_address(self):
        # What the live API answered for every address lookup on 2026-12-12.
        table = _table(ip={d: (200, _ip(d, error=True)) for d in LOOKALIKES},
                       mx={'example.net': (200, _mx('example.net', mx=True))})
        text, _, _ = _run(table)
        self.assertEqual(_rows(text), ['| `example[.]net` | `Common TLDs` | `failed` | `yes` |'])
        self.assertIn('Checked **1** of 4 lookalikes: 1 with an address or a mail server, 0 with neither.', text)
        self.assertIn('Not checked: 3 whose lookups failed.', text)
        self.assertIn('Lookups that failed: 4 for an address, 0 for a mail server.', text)

    def test_a_mail_server_answer_that_says_error_is_a_failed_check(self):
        table = _table(mx={d: (200, _mx(d, error=True)) for d in LOOKALIKES})
        text, _, _ = _run(table)
        self.assertIn('Failed dnstwister.report lookup: no lookalike could be checked', text)
        self.assertIn('0 with neither', text)

    def test_when_no_check_gets_an_answer_the_lookup_failed(self):
        for label, answer in FAILURES:
            with self.subTest(failure=label):
                table = _table(ip={d: answer for d in LOOKALIKES}, mx={d: answer for d in LOOKALIKES})
                text, _, _ = _run(table)
                self.assertIn('Failed dnstwister.report lookup', text)
                self.assertIn('Checked **0** of 4 lookalikes: 0 with an address or a mail server, 0 with neither.', text)
                self.assertNotIn(harness.EXCTEXT, text)
                self.assertNotIn(harness.SENTINEL, text)

    def test_a_failed_check_beside_a_found_address_is_shown_as_failed(self):
        table = _table(ip={'dxample.com': (200, _ip('dxample.com', ip='2001:db8::1'))},
                       mx={'dxample.com': (500, {})})
        text, _, _ = _run(table)
        self.assertIn('| `dxample[.]com` | `Bitsquatting` | `2001:db8::1` | `failed` |', text)
        self.assertIn('Lookups that failed: 0 for an address, 1 for a mail server.', text)

    def test_the_lookalike_and_its_address_are_typed_so_the_renderer_defangs_them(self):
        table = _table(ip={'dxample.com': (200, _ip('dxample.com', ip='2001:db8::1')),
                           'example.net': (200, _ip('example.net', ip='192.0.2.1'))},
                       mx={'login-example.com': (200, _mx('login-example.com', mx=True))})
        with _Isolated('dnstwister') as module:
            _answer_by_url(module.wire, table)
            result = module.command.process('@dnstwister', 'soc', 'alice', [QUERY], [], None)
        types = [{field['name']: field.get('stixtype') for field in record['fields']}
                 for record in result['responses'][0]['records']]
        self.assertEqual(types, [
            {'Lookalike': 'domain-name', 'Fuzzer': None, 'Address': 'ipv6-addr', 'Mail server': None},
            {'Lookalike': 'domain-name', 'Fuzzer': None, 'Address': 'ipv4-addr', 'Mail server': None},
            {'Lookalike': 'domain-name', 'Fuzzer': None, 'Address': None, 'Mail server': None}])

    def test_a_repeated_lookalike_is_checked_once(self):
        fuzz = _fuzz(ENTRIES + [_entry('dxample.com', 'Bitsquatting'), _entry('DXAMPLE.COM', 'Bitsquatting')])
        text, urls, _ = _run(_table(fuzz=fuzz))
        self.assertEqual(urls.count(API + 'ip/' + _hex('dxample.com')), 1)
        self.assertIn('of 4 lookalikes', text)


class GenerationTests(unittest.TestCase):
    def test_a_failed_generation_is_a_failed_lookup_and_checks_nothing(self):
        for label, answer in FAILURES:
            with self.subTest(failure=label):
                text, urls, _ = _run({FUZZ_URL: answer})
                self.assertEqual(urls, [FUZZ_URL])
                self.assertTrue(text.strip())
                self.assertNotIn('no lookalikes', text)
                self.assertNotIn('Checked', text)
                self.assertNotIn(harness.EXCTEXT, text)
                self.assertNotIn(harness.SENTINEL, text)
                if label == 'HTTP 429':
                    self.assertIn('limit reached', text)
                elif answer is FAILURES[-1][1] or label.endswith('not JSON'):
                    self.assertEqual(text, 'The dnstwister.report lookup failed; see the bot log for details.')
                else:
                    self.assertEqual(text, 'Failed dnstwister.report lookup, check the domain or try again later ...')

    def test_an_answer_without_a_list_of_lookalikes_is_a_failed_lookup(self):
        for fuzz in ({'fuzzy_domains': None}, {'fuzzy_domains': 'dxample.com'}, {'domain': QUERY},
                     _fuzz([{'domain': harness.HOSTILE}, {}, 'dxample.com', None, {'domain': 42}])):
            with self.subTest(fuzz=fuzz):
                text, urls, _ = _run({FUZZ_URL: (200, fuzz)})
                self.assertEqual(text, 'Failed dnstwister.report lookup, check the domain or try again later ...')
                self.assertEqual(urls, [FUZZ_URL])

    def test_no_lookalikes_is_said_only_for_a_list_without_any(self):
        for entries in ([], [_entry(QUERY, 'Original')]):
            with self.subTest(entries=entries):
                text, urls, _ = _run({FUZZ_URL: (200, _fuzz(entries))})
                self.assertEqual(text, 'dnstwister.report generates no lookalikes of `example.com`.')
                self.assertEqual(urls, [FUZZ_URL])

    def test_an_exception_is_logged_and_gets_a_fixed_line(self):
        with _Isolated('dnstwister') as module:
            _answer_by_url(module.wire, {FUZZ_URL: FAILURES[-1][1]})
            logging.disable(logging.NOTSET)
            with self.assertLogs('MatterBot', 'ERROR') as logs:
                text, _ = module.run(QUERY)
        self.assertEqual(text, 'The dnstwister.report lookup failed; see the bot log for details.')
        self.assertTrue(any('dnstwister module error' in line for line in logs.output))


class LimitTests(unittest.TestCase):
    def many(self, count, fuzzers=('Addition',)):
        domains = [f'example{i}.com' for i in range(count)]
        entries = [_entry(d, fuzzers[i * len(fuzzers) // count]) for i, d in enumerate(domains)]
        return _table(fuzz=_fuzz(entries), domains=domains), domains

    def test_the_request_cap_holds_and_the_reply_says_how_many_were_checked(self):
        table, _ = self.many(120)
        text, urls, _ = _run(table)
        self.assertEqual(len(urls), 101)
        self.assertIn('Checked **50** of 120 lookalikes', text)
        self.assertIn('Not checked: 70 over the limit of 101 requests per command.', text)
        text, urls, _ = _run(table, MAX_REQUESTS=11)
        self.assertEqual(len(urls), 11)
        self.assertIn('Checked **5** of 120 lookalikes', text)
        self.assertIn('115 over the limit of 11 requests per command', text)

    def test_a_capped_check_samples_every_fuzzer(self):
        table, domains = self.many(30, fuzzers=('Addition', 'Homoglyph', 'Common TLDs'))
        _, urls, _ = _run(table, MAX_REQUESTS=13)
        checked = {d for d in domains if API + 'ip/' + _hex(d) in urls}
        self.assertEqual(len(checked), 6)
        for start in (0, 10, 20):
            self.assertEqual(len(checked & set(domains[start:start + 10])), 2, sorted(checked))

    def test_only_so_many_rows_are_listed_and_the_rest_are_counted(self):
        table, domains = self.many(30)
        table.update({API + 'mx/' + _hex(d): (200, _mx(d, mx=True)) for d in domains})
        text, _, _ = _run(table)
        self.assertEqual(len(_rows(text)), 25)
        self.assertIn('_5 more not shown._', text)

    def test_too_many_requests_stops_the_checks(self):
        table = _table(ip={d: (429, {}) for d in LOOKALIKES})
        text, urls, _ = _run(table, CONCURRENCY=1)
        self.assertEqual(urls, [FUZZ_URL, API + 'ip/' + _hex('dxample.com')])
        self.assertIn('Failed dnstwister.report lookup', text)
        self.assertIn('Not checked: 1 whose lookups failed, 3 after dnstwister.report answered '
                      'that too many requests were sent.', text)

    def test_the_reply_comes_by_the_deadline_and_nothing_is_sent_after_it(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def hang():
            release.wait(5)
            return (200, _mx('dxample.com'))
        table = _table(mx={'dxample.com': hang})
        with _Isolated('dnstwister') as module:
            module.command.settings.DEADLINE, module.command.settings.CONCURRENCY = 0.3, 1
            _answer_by_url(module.wire, table)
            started = time.monotonic()
            text, _ = module.run(QUERY)
            elapsed = time.monotonic() - started
            release.set()
            for thread in threading.enumerate():
                if thread.name.startswith('ThreadPoolExecutor'):
                    thread.join(2)
            urls = [call['url'] for call in module.wire.calls]
        self.assertLess(elapsed, 2)
        self.assertEqual(urls, [FUZZ_URL, API + 'ip/' + _hex('dxample.com'), API + 'mx/' + _hex('dxample.com')])
        self.assertIn('Failed dnstwister.report lookup: no lookalike could be checked', text)
        self.assertIn('Not checked: 4 that did not finish within 0.3 seconds.', text)


class HostileAnswerTests(unittest.TestCase):
    """dnstwister.report controls these strings; they must not post mentions, links or table rows."""

    FOUND = {'ip': {'dxample.com': (200, _ip('dxample.com', ip='93.184.215.14'))},
             'mx': {'example.net': (200, _mx('example.net', mx=True))}}

    def test_no_field_of_any_answer_escapes_its_cell_or_redirects_a_request(self):
        sweeps = [('fuzz', _fuzz(ENTRIES), lambda v: _table(fuzz=v, **self.FOUND)),
                  ('ip', _ip('dxample.com', ip='93.184.215.14'),
                   lambda v: _table(ip={'dxample.com': (200, v)}, mx=self.FOUND['mx'])),
                  ('mx', _mx('example.net', mx=True),
                   lambda v: _table(ip=self.FOUND['ip'], mx={'example.net': (200, v)}))]
        reached = set()
        for name, answer, table in sweeps:
            for path in harness._string_paths(answer):
                field = f"{name}.{'.'.join(map(str, path))}"
                with self.subTest(field=field):
                    text, urls, _ = _run(table(harness._with_value(answer, path, harness.HOSTILE)))
                    problems, did_reach = harness._escapes(text)
                    self.assertEqual(problems, [])
                    for url in urls:
                        self.assertRegex(url, URL_RE)
                    if did_reach:
                        reached.add(field)
        # Only the fuzzer of a lookalike that gets a row is free text in the reply.
        self.assertEqual(reached, {'fuzz.fuzzy_domains.1.fuzzer', 'fuzz.fuzzy_domains.3.fuzzer'})

    def test_a_hostile_fuzzer_stays_in_its_code_span(self):
        entries = [_entry('dxample.com', harness.HOSTILE)] + ENTRIES[2:]
        text, _, _ = _run(_table(fuzz=_fuzz(entries), **self.FOUND))
        self.assertIn('| `dxample[.]com` | `ZQ1 @all [p](https://evil.example/p) ZQ2¦ZQ3 ZQ4` | `93[.]184.215.14` | `no` |',
                      text.splitlines())

    def test_a_lookalike_that_is_not_a_domain_name_is_skipped_and_counted(self):
        entries = ENTRIES + [{'domain': '[p](https://evil.example/p)', 'fuzzer': 'Addition'},
                             {'domain': 'a.example/../x'}, {'domain': '@all.example.com'}, {'domain': 'x .com'}]
        text, urls, _ = _run(_table(fuzz=_fuzz(entries)))
        self.assertIn('of 4 lookalikes', text)
        self.assertIn('Skipped 4 entries of the answer that were not a domain name.', text)
        self.assertEqual(len(urls), 9)
        self.assertNotIn('evil.example', text)

    def test_an_address_that_is_not_an_address_is_a_failed_check(self):
        for ip in (harness.HOSTILE, '93.184.215.14 @all', 'evil.example', 3232235777, None, True, ['1.1.1.1']):
            with self.subTest(ip=ip):
                text, _, _ = _run(_table(ip={'dxample.com': (200, _ip('dxample.com', ip=ip))}))
                self.assertIn('Lookups that failed: 1 for an address', text)
                self.assertNotIn('@all', text)
                self.assertNotIn('evil.example', text)
                self.assertNotIn('192.168', text)

    def test_a_mail_answer_that_is_not_yes_or_no_is_a_failed_check(self):
        for mx in ('true', 1, None, harness.HOSTILE):
            with self.subTest(mx=mx):
                text, _, _ = _run(_table(mx={'example.net': (200, _mx('example.net', mx=mx))}))
                self.assertIn('Lookups that failed: 0 for an address, 1 for a mail server.', text)
                self.assertEqual(_rows(text), [])


class InputTests(unittest.TestCase):
    def test_anything_but_a_domain_queries_nothing(self):
        for value in ('8.8.8.8', '2001:4860:4860::8888', '8.8.8.0/24', 'https://example.com/a',
                      'd41d8cd98f00b204e9800998ecf8427e', 'CVE-2021-44228', 'AS15169', 'hello there', '   '):
            with self.subTest(value=value):
                text, urls, _ = _run(_table(), params=(value,))
                self.assertEqual(urls, [])
                self.assertEqual(text, 'You must specify a domain!')

    def test_no_argument_queries_nothing(self):
        text, urls, _ = _run(_table(), params=())
        self.assertEqual(urls, [])
        self.assertEqual(text, 'You must specify a domain!')

    def test_a_defanged_or_capitalised_domain_is_looked_up_as_the_domain(self):
        for typed in ('example[.]com', 'EXAMPLE.COM'):
            with self.subTest(typed=typed):
                self.assertEqual(_run(_table(), params=(typed,))[1][0], FUZZ_URL)


if __name__ == '__main__':
    unittest.main()
