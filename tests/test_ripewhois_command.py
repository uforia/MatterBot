"""ripewhois: RIPEstat's registry records and routing for an IPv4 address or a range, and an AS's announced prefixes."""

import importlib
import json
import sys
import time
import unittest
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

RECORDED = json.loads((REPO_ROOT / 'tests' / 'fixtures' / 'commands' / 'ripewhois.json').read_text())
ANSWER = RECORDED['answer']


NO_HISTORY = {'status': 'ok', 'data': {'query_starttime': '2000-08-01T00:00:00', 'query_endtime': '2026-12-21T16:00:00',
                                       'by_origin': []}}


def _run(value, payload=None, status=200, raise_exc=None, key=None):
    """process() with RIPE WHOIS answering `payload`, and RIPEstat an empty routing history and a valid ROA.

    Returns (the rendered message or None, the requests made).
    """
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.ripewhois.command')
        if key:
            command.settings.APIURL['ripewhois']['key'] = key
        calls = []

        def request(method, url, headers=None, **kwargs):
            calls.append({'url': str(url)})
            if '/routing-history/' in str(url):
                return harness._Response(200, NO_HISTORY)
            if '/rpki-validation/' in str(url):
                return harness._Response(200, {'status': 'ok', 'data': {'status': 'valid'}})
            if raise_exc:
                raise raise_exc
            return harness._Response(status, ANSWER if payload is None else payload)

        wire.request = request
        result = command.process('@ripewhois', 'soc', 'alice', [value], [], None)
        message = to_legacy(result)['messages'][0] if result else None
        return message, calls


def _rows(message):
    return [line for line in message['text'].split('\n') if line.startswith('| **') or line.startswith('| ***')]


def _headers(message):
    return [field['title'] for field in message['card']['attachments'][0]['fields'] if not field['value']]


def _answer(*records, authorities=('ripe',)):
    return {'status': 'ok', 'data': {'authorities': list(authorities), 'irr_records': [],
                                     'records': [[{'key': key, 'value': value} for key, value in record] for record in records]}}


class RipewhoisTests(unittest.TestCase):
    def test_the_recorded_answer_from_arin(self):
        message, calls = _run('8.8.8.8')
        self.assertEqual(sorted(call['url'] for call in calls), [
            'https://stat.ripe.net/data/routing-history/data.json?resource=8.8.8.8',
            'https://stat.ripe.net/data/rpki-validation/data.json?resource=AS15169&prefix=8.8.8.0%2F24',
            'https://stat.ripe.net/data/whois/data.json?resource=8.8.8.8'])
        self.assertTrue(message['text'].startswith('**RIPE WHOIS**\n\nLookup of `8.8.8.8`:'))
        self.assertEqual(_rows(message), [
            '| ***Network*** |  |',
            '| **Range** | `8.8.8.0 - 8.8.8.255` |',
            '| **CIDR** | `8.8.8.0/24` |',
            '| **Origin AS** | `AS15169` |',
            '| ***Owner*** |  |',
            '| **Network Name** | `GOGL` |',
            '| **Organisation** | `Google LLC, Google` |',
            '| **Org ID** | `GOGL` |',
            '| **Route Maintainer** | `MAINT-AS15169` |',
            '| **Country** | :flag-us: `US` |',
            '| **Registry** | `ARIN` |',
            '| ***Routing*** |  |',
            '| **Routing history** | `no announcement seen` |',
            '| **ROA for the route object** | `valid` |',
        ])
        self.assertEqual(_headers(message), ['Network', 'Owner', 'Routing'])

    def test_the_registration_and_the_route_object_keep_their_own_maintainer(self):
        # For leased space they differ: the holder's maintainer, the announcer's (#541).
        answer = _answer([('inetnum', '198.51.100.0 - 198.51.100.255'), ('org', 'ORG-LESSOR1-RIPE'),
                          ('mnt-by', 'LESSOR-MNT')])
        answer['data']['irr_records'] = [[{'key': 'route', 'value': '198.51.100.0/24'},
                                          {'key': 'origin', 'value': 'AS64500'},
                                          {'key': 'mnt-by', 'value': 'LESSEE-MNT'}]]
        rows = _rows(_run('198.51.100.7', answer)[0])
        for expected in ('| **Org ID** | `ORG-LESSOR1-RIPE` |', '| **Maintainer** | `LESSOR-MNT` |',
                         '| **Route Maintainer** | `LESSEE-MNT` |', '| **Origin AS** | `AS64500` |'):
            self.assertIn(expected, rows)

    def test_a_cidr_range_is_looked_up_as_it_is(self):
        message, calls = _run('193.0.0.0/21', _answer([('inetnum', '193.0.0.0 - 193.0.7.255'), ('netname', 'RIPE-NCC')]))
        self.assertEqual(sorted(call['url'] for call in calls), [
            'https://stat.ripe.net/data/routing-history/data.json?resource=193.0.0.0%2F21',
            'https://stat.ripe.net/data/whois/data.json?resource=193.0.0.0/21'])
        self.assertTrue(message['text'].startswith('**RIPE WHOIS**\n\nLookup of `193.0.0.0/21`:'))

    def test_a_ripe_record_in_lower_case(self):
        answer = _answer([('inetnum', '193.0.0.0 - 193.0.7.255'), ('netname', 'RIPE-NCC'), ('descr', 'RIPE Network Coordination Centre'),
                          ('country', 'NL'), ('origin', '3333')])
        self.assertEqual(_rows(_run('193.0.6.139', answer)[0]), [
            '| ***Network*** |  |',
            '| **Range** | `193.0.0.0 - 193.0.7.255` |',
            '| **Origin AS** | `AS3333` |',
            '| ***Owner*** |  |',
            '| **Network Name** | `RIPE-NCC` |',
            '| **Organisation** | `RIPE Network Coordination Centre` |',
            '| **Country** | :flag-nl: `NL` |',
            '| **Registry** | `RIPE` |',
            '| ***Routing*** |  |',
            '| **Routing history** | `no announcement seen` |',
        ])

    def test_several_countries_are_listed_without_flags(self):
        rows = _rows(_run('8.8.8.8', _answer([('country', 'NL')], [('Country', 'DE')]))[0])
        self.assertIn('| **Country** | `NL, DE` |', rows)

    def test_a_value_in_several_records_is_shown_once(self):
        rows = _rows(_run('8.8.8.8', _answer([('descr', 'Google')], [('OrgName', 'Google'), ('descr', 'Google, Alphabet')]))[0])
        self.assertIn('| **Organisation** | `Google, Alphabet` |', rows)

    def test_an_error_and_an_answer_without_records(self):
        self.assertEqual(_run('8.8.8.8', {'status': 'error'})[0]['text'], 'RIPE WHOIS errored out while searching for `8.8.8.8`')
        for answer in (_answer(authorities=()), {'status': 'ok'}, {'status': 'ok', 'data': {'records': 'x'}}):
            with self.subTest(answer=answer):
                self.assertEqual(_run('8.8.8.8', answer)[0]['text'], 'RIPE WHOIS has no records for `8.8.8.8`.')

    def test_anything_but_an_ipv4_address_a_range_or_an_as_number_asks_nothing(self):
        for value in ('example.com', '2001:db8::1', '999.1.1.1', '8.8.8.8\n', 'CVE-2021-44228', 'hello there'):
            with self.subTest(value=value):
                self.assertEqual(_run(value), (None, []))

    def test_an_error_on_the_wire_is_reported_without_its_text(self):
        message, _ = _run('8.8.8.8', raise_exc=RuntimeError('boom'))
        self.assertEqual(message['text'], 'The RIPE WHOIS lookup failed; see the bot log for details.')

    # The registry text comes from whoever registered the range.
    def test_registry_text_stays_in_its_code_span(self):
        answer = _answer([('descr', 'Evil` @all | [x](https://evil.example)\nrow'), ('country', 'N`L'), ('netname', 'a|b')])
        rows = _rows(_run('8.8.8.8', answer)[0])
        for expected in ('| **Organisation** | `Evil @all ¦ [x](https://evil.example) row` |',
                         '| **Country** | `NL` |', '| **Network Name** | `a¦b` |'):
            self.assertIn(expected, rows)


def _call_key(url):
    """`<data call>:<resource>`, `rpki-validation:<origin>:<prefix>` for a ROA check: what a RIPEstat request asks."""
    parts = urllib.parse.urlsplit(url)
    call = parts.path.rstrip('/').split('/')[-2]
    query = dict(urllib.parse.parse_qsl(parts.query))
    if call == 'rpki-validation':
        return f"{call}:{query.get('resource')}:{query.get('prefix')}"
    return f"{call}:{query.get('resource')}"


def _ok(data):
    return {'status': 'ok', 'data': data}


WINDOW = {'query_starttime': '2026-12-06T16:00:00', 'query_endtime': '2026-12-20T16:00:00'}
STEADY = {'prefix': '198.51.100.0/24', 'timelines': [{'starttime': '2026-12-06T16:00:00', 'endtime': '2026-12-20T16:00:00'}]}
NEW = {'prefix': '203.0.113.0/24', 'timelines': [{'starttime': '2026-12-12T08:00:00', 'endtime': '2026-12-20T16:00:00'}]}
PATCHY = {'prefix': '192.0.2.0/23', 'timelines': [{'starttime': '2026-12-06T16:00:00', 'endtime': '2026-12-08T00:00:00'},
                                                  {'starttime': '2026-12-10T00:00:00', 'endtime': '2026-12-20T16:00:00'}]}
AS_ANSWERS = {
    'whois:AS64500': _ok({'authorities': ['ripe'], 'records': [[
        {'key': 'aut-num', 'value': 'AS64500'}, {'key': 'as-name', 'value': 'EXAMPLE-AS'},
        {'key': 'org', 'value': 'ORG-EX1-RIPE'}, {'key': 'mnt-by', 'value': 'EXAMPLE-MNT'}]]}),
    'announced-prefixes:AS64500': _ok({**WINDOW, 'prefixes': [STEADY, NEW, PATCHY]}),
    'as-routing-consistency:AS64500': _ok({'prefixes': [
        {'prefix': '198.51.100.0/24', 'in_bgp': True, 'in_whois': True},
        {'prefix': '203.0.113.0/24', 'in_bgp': True, 'in_whois': True},
        {'prefix': '192.0.2.0/23', 'in_bgp': True, 'in_whois': False}]}),
    'whois:198.51.100.0/24': _ok({'records': [[{'key': 'netname', 'value': 'STEADY-NET'}, {'key': 'mnt-by', 'value': 'EXAMPLE-MNT'}]]}),
    'whois:203.0.113.0/24': _ok({'records': [[{'key': 'org-name', 'value': 'Lessor BV'}, {'key': 'mnt-by', 'value': 'LESSOR-MNT'}]]}),
    'whois:192.0.2.0/23': _ok({'records': [[{'key': 'descr', 'value': 'Other Holder'}, {'key': 'mnt-by', 'value': 'OTHER-MNT'}]]}),
    'rpki-validation:AS64500:198.51.100.0/24': _ok({'status': 'valid'}),
    'rpki-validation:AS64500:203.0.113.0/24': _ok({'status': 'unknown'}),
    'rpki-validation:AS64500:192.0.2.0/23': _ok({'status': 'invalid_asn'}),
}


def _run_stat(value='AS64500', answers=None, fail=(), slow=(), settings=None):
    """process() for `value`, each RIPEstat request answered by its _call_key() in `answers`.

    `fail`: keys whose request raises; `slow`: keys whose request takes longer than the fan-out may wait.
    Returns (the rendered message or None, the text and card lines as one string, the keys asked).
    """
    answers = AS_ANSWERS if answers is None else answers
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.ripewhois.command')
        for name, value_ in (settings or {}).items():
            setattr(command.settings, name, value_)
        asked = []

        def request(method, url, headers=None, **kwargs):
            key = _call_key(str(url))
            asked.append(key)
            if key in fail:
                raise RuntimeError(f'boom {harness.EXCTEXT}')
            if key in slow:
                time.sleep(0.3)
            return harness._Response(200, answers.get(key, _ok({})))

        wire.request = request
        if slow:
            command._FIRST_SECONDS, command._DEADLINE_SECONDS, command._ROA_SECONDS = 0.1, 0.2, 0.05
        started = time.monotonic()
        result = command.process('@ripewhois', 'soc', 'alice', [value], [], None)
        took = time.monotonic() - started
        if slow:
            time.sleep(0.5)  # a call left running past the deadline ends here, on the fake wire
        message = to_legacy(result)['messages'][0] if result else None
        rendered = '\n'.join([message['text']] + harness._card_lines(message.get('card'))) if message else ''
        return message, rendered, asked, took


def _table(message):
    """The prefix table's rows, as the text renders them."""
    return [line for line in message['text'].split('\n') if line.startswith('| `')]


class AutonomousSystemTests(unittest.TestCase):
    """An AS number: its record, its announced prefixes, and the ones that stand out (#541)."""

    def test_the_counts_come_first_then_the_prefixes_that_stand_out(self):
        message, _, _, _ = _run_stat()
        rows = _rows(message)
        for expected in ('| **AS** | `AS64500` |', '| **AS Name** | `EXAMPLE-AS` |', '| **Org ID** | `ORG-EX1-RIPE` |',
                         '| **Maintainer** | `EXAMPLE-MNT` |',
                         '| **Announced** | `3` |', '| **From** | `2026-12-06T16:00:00` |',
                         '| **To** | `2026-12-20T16:00:00` |', '| **New in the window** | `1` |',
                         '| **Without a route object** | `1` |', '| **Intermittent** | `1` |',
                         '| **Holder and ROA shown** | `3 of 3` |'):
            self.assertIn(expected, rows)
        text = message['text']
        self.assertLess(text.index('Holder and ROA shown'), text.index('Announced prefixes, the ones that stand out first'))
        self.assertEqual(_table(message), [
            '| `203.0.113.0/24` | `Lessor BV` | `LESSOR-MNT` | `unknown` | `2026-12-12T08:00:00` | `new in the window` |',
            '| `192.0.2.0/23` | `Other Holder` | `OTHER-MNT` | `invalid_asn` | `2026-12-06T16:00:00` | `no route object, intermittent` |',
            '| `198.51.100.0/24` | `STEADY-NET` | `EXAMPLE-MNT` | `valid` | `2026-12-06T16:00:00` | `-` |',
        ])

    def test_it_asks_ripestat_for_the_record_the_prefixes_and_each_shown_prefix(self):
        _, _, asked, _ = _run_stat()
        self.assertEqual(sorted(asked[:3]), ['announced-prefixes:AS64500', 'as-routing-consistency:AS64500', 'whois:AS64500'])
        prefixes = ('198.51.100.0/24', '203.0.113.0/24', '192.0.2.0/23')
        self.assertEqual(sorted(asked[3:]), sorted([f'whois:{prefix}' for prefix in prefixes] +
                                                   [f'rpki-validation:AS64500:{prefix}' for prefix in prefixes]))

    def test_max_prefixes_bounds_the_lookups_and_the_rest_are_counted(self):
        message, _, asked, _ = _run_stat(settings={'MAX_PREFIXES': 1})
        self.assertIn('| **Holder and ROA shown** | `1 of 3` |', _rows(message))
        self.assertEqual(len(_table(message)), 1)
        self.assertTrue(_table(message)[0].startswith('| `203.0.113.0/24` |'))
        self.assertEqual(len(asked), 5)

    def test_the_largest_come_first_when_nothing_stands_out(self):
        answers = dict(AS_ANSWERS, **{'announced-prefixes:AS64500': _ok({**WINDOW, 'prefixes': [STEADY, dict(STEADY, prefix='192.0.2.0/23')]}),
                                      'as-routing-consistency:AS64500': _ok({'prefixes': []})})
        message, _, _, _ = _run_stat(answers=answers, settings={'MAX_PREFIXES': 1})
        self.assertTrue(_table(message)[0].startswith('| `192.0.2.0/23` |'))

    def test_the_sourceapp_goes_with_every_request_when_set(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.ripewhois.command')
            command.settings.SOURCEAPP = 'example-soc'
            urls = []
            wire.request = lambda method, url, headers=None, **kw: (urls.append(str(url)), harness._Response(200, AS_ANSWERS.get(_call_key(str(url)), _ok({}))))[1]
            command.process('@ripewhois', 'soc', 'alice', ['AS64500'], [], None)
        self.assertTrue(urls)
        self.assertTrue(all('sourceapp=example-soc' in url for url in urls), urls)

    def test_a_prefix_whose_lookups_fail_keeps_its_row(self):
        message, _, _, _ = _run_stat(fail=('whois:203.0.113.0/24', 'rpki-validation:AS64500:203.0.113.0/24'))
        self.assertIn('| `203.0.113.0/24` | `-` | `-` | `no answer` | `2026-12-12T08:00:00` | `new in the window` |', _table(message))

    def test_a_prefix_that_takes_too_long_is_shown_without_an_answer(self):
        message, _, _, _ = _run_stat(slow=('rpki-validation:AS64500:203.0.113.0/24',))
        self.assertIn('| `203.0.113.0/24` | `-` | `-` | `no answer in time` | `2026-12-12T08:00:00` | `new in the window` |',
                      _table(message))

    def test_a_first_call_that_takes_too_long_costs_its_part_only(self):
        message, _, _, _ = _run_stat(slow=('as-routing-consistency:AS64500',))
        rows = _rows(message)
        self.assertIn('| **Without a route object** | `no answer` |', rows)
        self.assertIn('| **New in the window** | `1` |', rows)
        self.assertEqual(len(_table(message)), 3)

    def test_the_whole_lookup_ends_by_its_deadline(self):
        _, _, asked, took = _run_stat(slow=('rpki-validation:AS64500:203.0.113.0/24', 'whois:192.0.2.0/23'))
        self.assertLess(took, 0.3)
        # The prefix whose whois answered after the deadline does not go on to ask for its ROA.
        self.assertNotIn('rpki-validation:AS64500:192.0.2.0/23', asked)

    def test_without_the_prefixes_the_record_is_still_shown(self):
        message, _, _, _ = _run_stat(fail=('announced-prefixes:AS64500', 'as-routing-consistency:AS64500'))
        self.assertIn('| **AS Name** | `EXAMPLE-AS` |', _rows(message))
        self.assertEqual(_table(message), [])

    def test_when_ripestat_answers_nothing_the_lookup_says_it_failed(self):
        message, rendered, _, _ = _run_stat(fail=('whois:AS64500', 'announced-prefixes:AS64500', 'as-routing-consistency:AS64500'))
        self.assertEqual(message['text'], 'The RIPE WHOIS lookup failed; see the bot log for details.')
        self.assertNotIn(harness.EXCTEXT, rendered)

    def test_an_as_with_no_records_and_no_prefixes(self):
        message, _, _, _ = _run_stat(answers={'whois:AS64500': _ok({'records': []}),
                                         'announced-prefixes:AS64500': _ok({**WINDOW, 'prefixes': []})})
        self.assertIn('| **Announced** | `0` |', _rows(message))

    def test_a_long_holder_is_cut_to_fit_the_table(self):
        # A lease token in a `descr` runs to 200 characters; the answer reaches the AI in 4,000.
        token = '-----BEGIN TOKEN-----' + 'e5' * 64 + '-----END TOKEN-----'
        answers = dict(AS_ANSWERS, **{'whois:203.0.113.0/24': _ok({'records': [[{'key': 'descr', 'value': token}]]})})
        message, _, _, _ = _run_stat(answers=answers)
        self.assertIn(f'| `203.0.113.0/24` | `{token[:80]}` |', _table(message)[0])

    def test_an_as_number_the_registry_writes_without_as_is_shown_with_it(self):
        answers = dict(AS_ANSWERS, **{'whois:AS64500': _ok({'records': [[{'key': 'aut-num', 'value': '64500'}]]})})
        self.assertIn('| **AS** | `AS64500` |', _rows(_run_stat(answers=answers)[0]))

    def test_the_as_number_is_taken_in_any_case(self):
        for value in ('as64500', 'AS64500'):
            with self.subTest(value=value):
                self.assertIn('whois:AS64500', _run_stat(value)[2])

    # Every string in these answers comes from whoever registered or announced the space.
    def test_hostile_registry_and_routing_text_stays_in_its_code_span(self):
        hostile = harness.HOSTILE
        answers = dict(AS_ANSWERS)
        answers['whois:AS64500'] = _ok({'records': [[{'key': 'as-name', 'value': hostile}, {'key': 'mnt-by', 'value': hostile}]]})
        answers['announced-prefixes:AS64500'] = _ok({'query_starttime': hostile, 'query_endtime': hostile,
                                                     'prefixes': [dict(NEW, timelines=[{'starttime': hostile}]),
                                                                  {'prefix': hostile, 'timelines': []}]})
        answers['whois:203.0.113.0/24'] = _ok({'records': [[{'key': 'org-name', 'value': hostile}, {'key': 'mnt-by', 'value': hostile}]]})
        answers['rpki-validation:AS64500:203.0.113.0/24'] = _ok({'status': hostile})
        _, rendered, _, _ = _run_stat(answers=answers)
        problems, reached = harness._escapes(rendered)
        self.assertTrue(reached)
        self.assertEqual(set(problems), set())



class WindowTests(unittest.TestCase):
    """A window after the indicator sets how far back RIPEstat looks, up to MAX_WINDOW_DAYS (#541)."""

    def _urls(self, params, settings=None):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.ripewhois.command')
            for name, value in (settings or {}).items():
                setattr(command.settings, name, value)
            urls = []
            wire.request = lambda method, url, headers=None, **kw: (urls.append(str(url)), harness._Response(
                200, {**AS_ANSWERS, **IP_ANSWERS}.get(_call_key(str(url)), _ok({}))))[1]
            result = command.process('@ripewhois', 'soc', 'alice', params, [], None)
            return (to_legacy(result)['messages'][0] if result else None), urls

    @staticmethod
    def _start(urls, call):
        return [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)).get('starttime')
                for url in urls if f'/{call}/' in url]

    def test_it_sets_the_start_of_the_announced_prefixes_and_the_routing_history(self):
        _, urls = self._urls(['AS64500', '30d'])
        [start] = self._start(urls, 'announced-prefixes')
        # At midnight UTC, where RIPEstat's blocks start: else every prefix is "new".
        self.assertRegex(start, r'^\d{4}-\d{2}-\d{2}T00:00$')
        _, urls = self._urls([ADDRESS, '2w'])
        self.assertEqual(len(self._start(urls, 'routing-history')[0]), 16)

    def test_without_one_ripestat_keeps_its_default(self):
        _, urls = self._urls(['AS64500'])
        self.assertEqual(self._start(urls, 'announced-prefixes'), [None])

    def test_one_too_long_or_not_one_is_refused_and_nothing_is_asked(self):
        for params, text in ((['AS64500', '91d'], 'A window reaches back 90 days at most.'),
                             (['AS64500', '400d'], 'A window reaches back 90 days at most.'),
                             (['AS64500', 'forever'], 'A window is a number of days or weeks ("90d", "12w") or a start date ("2026-10-01").')):
            with self.subTest(params=params):
                message, urls = self._urls(params)
                self.assertEqual(message['text'], text)
                self.assertEqual(urls, [])

    def test_the_bound_is_a_setting(self):
        message, _ = self._urls(['AS64500', '91d'], {'MAX_WINDOW_DAYS': 365})
        self.assertNotIn('at most', message['text'])


HISTORY_END = '2026-12-21T16:00:00'


def _announced(prefix, *spans):
    return {'prefix': prefix, 'timelines': [{'starttime': start, 'endtime': end} for start, end in spans]}


def _history(*by_origin):
    return _ok({'query_starttime': '2000-08-01T00:00:00', 'query_endtime': HISTORY_END,
                'by_origin': [{'origin': origin, 'prefixes': list(prefixes)} for origin, *prefixes in by_origin]})


# Leased space: registered with one origin (the route object), announced now by another,
# and by others before it. A /0-like leak and a more specific that misses the address too.
ADDRESS = '198.51.100.7'
IP_ANSWERS = {
    f'whois:{ADDRESS}': _ok({'authorities': ['ripe'],
                             'records': [[{'key': 'inetnum', 'value': '198.51.100.0 - 198.51.100.255'},
                                          {'key': 'org', 'value': 'ORG-LESSOR1-RIPE'}, {'key': 'mnt-by', 'value': 'LESSOR-MNT'}]],
                             'irr_records': [[{'key': 'route', 'value': '198.51.100.0/24'}, {'key': 'origin', 'value': 'AS64501'}]]}),
    f'routing-history:{ADDRESS}': _history(
        ('64500', _announced('198.51.100.0/24', ('2026-12-09T00:00:00', '2026-12-20T23:59:59'), ('2026-12-21T00:00:00', HISTORY_END))),
        ('64501', _announced('198.51.100.0/24', ('2025-01-01T00:00:00', '2026-11-30T23:59:59')),
                  _announced('198.51.100.0/22', ('2024-01-01T00:00:00', HISTORY_END))),
        ('64502', _announced('0.0.0.0/1', ('2008-05-05T00:00:00', '2008-05-16T23:59:59'))),
        ('64503', _announced('198.51.100.128/25', ('2026-12-01T00:00:00', HISTORY_END)))),
    'rpki-validation:AS64500:198.51.100.0/24': _ok({'status': 'invalid_asn'}),
    'rpki-validation:AS64501:198.51.100.0/24': _ok({'status': 'valid'}),
}


class RoutingTests(unittest.TestCase):
    """An address or a range: who announces it now, whether a ROA covers that, and who announced it before (#541)."""

    def test_who_announces_it_now_whether_a_roa_covers_that_and_who_did_before(self):
        message, _, _, _ = _run_stat(ADDRESS, IP_ANSWERS)
        rows = _rows(message)
        for expected in ('| **Org ID** | `ORG-LESSOR1-RIPE` |', '| **Origin AS** | `AS64501` |',
                         '| **Announced now by** | `AS64500` |', '| **Announced as** | `198.51.100.0/24` |',
                         '| **ROA** | `invalid_asn` |', '| **ROA for the route object** | `valid` |',
                         '| **Origins seen** | `3` |', '| **Seen since** | `2024-01-01T00:00:00` |',
                         '| **History shown** | `4 of 4` |'):
            self.assertIn(expected, rows)
        # The most recent first; the leak wider than a /8 is left out.
        self.assertEqual(_table(message), [
            '| `AS64503` | `198.51.100.128/25` | `2026-12-01T00:00:00` | `now` |',
            '| `AS64500` | `198.51.100.0/24` | `2026-12-09T00:00:00` | `now` |',
            '| `AS64501` | `198.51.100.0/22` | `2024-01-01T00:00:00` | `now` |',
            '| `AS64501` | `198.51.100.0/24` | `2025-01-01T00:00:00` | `2026-11-30T23:59:59` |',
        ])

    def test_it_asks_for_the_roa_of_the_announcement_and_of_the_route_object(self):
        _, _, asked, _ = _run_stat(ADDRESS, IP_ANSWERS)
        self.assertEqual(sorted(asked), [f'routing-history:{ADDRESS}', 'rpki-validation:AS64500:198.51.100.0/24',
                                         'rpki-validation:AS64501:198.51.100.0/24', f'whois:{ADDRESS}'])

    def test_a_route_object_for_the_announcement_is_checked_once(self):
        answers = dict(IP_ANSWERS)
        answers[f'whois:{ADDRESS}'] = _ok({'irr_records': [[{'key': 'route', 'value': '198.51.100.0/24'},
                                                           {'key': 'origin', 'value': 'AS64500'}]]})
        message, _, asked, _ = _run_stat(ADDRESS, answers)
        self.assertEqual([key for key in asked if key.startswith('rpki')], ['rpki-validation:AS64500:198.51.100.0/24'])
        self.assertNotIn('ROA for the route object', message['text'])

    def test_a_more_specific_announcement_that_misses_the_address_does_not_cover_it(self):
        answers = dict(IP_ANSWERS)
        answers[f'routing-history:{ADDRESS}'] = _history(
            ('64503', _announced('198.51.100.128/25', ('2026-12-01T00:00:00', HISTORY_END))),
            ('64501', _announced('198.51.100.0/24', ('2025-01-01T00:00:00', '2026-11-30T23:59:59'))))
        message, _, asked, _ = _run_stat(ADDRESS, answers)
        rows = _rows(message)
        self.assertIn('| **Announced now by** | `no route covers it now` |', rows)
        self.assertNotIn('| **ROA** |', '\n'.join(rows))
        self.assertIn('| **ROA for the route object** | `valid` |', rows)
        self.assertEqual([key for key in asked if key.startswith('rpki')], ['rpki-validation:AS64501:198.51.100.0/24'])

    def test_the_most_recent_ten_are_shown_and_the_rest_counted(self):
        answers = dict(IP_ANSWERS)
        answers[f'routing-history:{ADDRESS}'] = _history(*[
            (str(64500 + n), _announced('198.51.100.0/24', (f'2026-{n:02d}-01T00:00:00', f'2026-{n:02d}-10T00:00:00')))
            for n in range(1, 13)])
        message, _, _, _ = _run_stat(ADDRESS, answers)
        self.assertIn('| **History shown** | `10 of 12` |', _rows(message))
        table = _table(message)
        self.assertEqual(len(table), 10)
        self.assertTrue(table[0].startswith('| `AS64512` |'))

    def test_without_a_routing_history_the_registry_record_and_the_route_objects_roa_remain(self):
        message, rendered, _, _ = _run_stat(ADDRESS, IP_ANSWERS, fail=(f'routing-history:{ADDRESS}',))
        rows = _rows(message)
        for expected in ('| **Org ID** | `ORG-LESSOR1-RIPE` |', '| **Routing history** | `no answer` |',
                         '| **ROA for the route object** | `valid` |'):
            self.assertIn(expected, rows)
        self.assertNotIn(harness.EXCTEXT, rendered)

    def test_a_slow_routing_history_costs_its_part_only(self):
        message, _, _, took = _run_stat(ADDRESS, IP_ANSWERS, slow=(f'routing-history:{ADDRESS}',))
        self.assertLess(took, 0.3)
        self.assertIn('| **Routing history** | `no answer` |', _rows(message))
        self.assertIn('| **Org ID** | `ORG-LESSOR1-RIPE` |', _rows(message))

    def test_an_announcement_of_unregistered_space_is_shown(self):
        answers = dict(IP_ANSWERS)
        answers[f'whois:{ADDRESS}'] = _ok({'records': []})
        message, _, _, _ = _run_stat(ADDRESS, answers)
        self.assertIn('| **Announced now by** | `AS64500` |', _rows(message))

    def test_a_range_is_covered_by_the_announcements_as_wide_or_wider(self):
        answers = {key.replace(ADDRESS, '198.51.100.0/24'): value for key, value in IP_ANSWERS.items()}
        message, _, _, _ = _run_stat('198.51.100.0/24', answers)
        self.assertIn('| **Announced now by** | `AS64500` |', _rows(message))

    # Every string in these answers comes from whoever announced the space or registered the ROA.
    def test_hostile_routing_text_stays_in_its_code_span(self):
        hostile = harness.HOSTILE
        answers = dict(IP_ANSWERS)
        answers[f'routing-history:{ADDRESS}'] = _ok({'query_endtime': HISTORY_END, 'by_origin': [
            {'origin': hostile, 'prefixes': [_announced('198.51.100.0/24', (hostile, HISTORY_END))]},
            {'origin': '64500', 'prefixes': [_announced(hostile, ('2026-12-01T00:00:00', HISTORY_END)),
                                             _announced('198.51.100.0/24', ('2026-12-01T00:00:00', hostile))]}]})
        answers['rpki-validation:AS64501:198.51.100.0/24'] = _ok({'status': hostile})
        _, rendered, _, _ = _run_stat(ADDRESS, answers)
        problems, reached = harness._escapes(rendered)
        self.assertTrue(reached)
        self.assertEqual(set(problems), set())


if __name__ == '__main__':
    unittest.main()
