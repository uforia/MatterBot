"""validin shows a domain's or an address's DNS history from Validin as a card, a table per record type."""

import copy
import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

BASE = 'https://app.validin.com/api/axon/'
KEY = {'APIURL': {'validin': {'url': BASE, 'key': 'test-key'}}}
DAY = 86400
JAN_2026 = 1767225600   # 2026-01-01 00:00 UTC


def _rec(value, kind, first, last, key='example.com'):
    return {'key': key, 'value': value, 'value_type': kind, 'first_seen': first, 'last_seen': last}


# In the shape of https://docs.validin.com/reference/getdnshistory; the records are made up.
DOMAIN = {'query_key': 'example.com', 'status': 'finished', 'records_returned': 5, 'limited': False, 'records': {
    'NX': [_rec('', 'raw', JAN_2026, JAN_2026)],
    'NS': [_rec('ns1.example.net', 'dom', JAN_2026, JAN_2026 + DAY)],
    'WEIRD': [_rec('some text', 'raw', JAN_2026, JAN_2026)],
    'A': [_rec('192.0.2.1', 'ip4', JAN_2026 - 10 * DAY, JAN_2026 - 5 * DAY),
          _rec('192.0.2.2', 'ip4', JAN_2026, JAN_2026 + 2 * DAY)],
    'AAAA': [_rec('2001:db8::1', 'ip6', JAN_2026, JAN_2026)]}}


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return copy.deepcopy(self._payload)


def _run(params, status=200, payload=None, settings=KEY):
    """process() with Validin answering (status, payload); returns (the result, its text, the requests made)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.validin.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs))
            if payload == 'raise':
                raise command.requests.RequestException(f'GET {url} refused')
            return _Answer(status, payload)

        command.requests.get = get
        result = command.process('@validin', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _table(result, index):
    return [{field['name']: field for field in record['fields']} for record in result['responses'][index]['records']]


class RequestTests(unittest.TestCase):
    def test_the_documented_paths(self):
        for value, path in (('Example[.]com', 'domain/dns/history/example.com'),
                            ('hxxps://example[.]com/a/b', 'domain/dns/history/example.com'),
                            ('192.0.2.1', 'ip/dns/history/192.0.2.1'), ('2001:db8::1', 'ip/dns/history/2001%3Adb8%3A%3A1')):
            with self.subTest(value=value):
                _, _, asked = _run([value], payload=DOMAIN)
                (url, kwargs), = asked
                self.assertEqual(url, BASE + path)
                self.assertEqual(kwargs['headers']['Authorization'], 'Bearer test-key')
                self.assertIs(kwargs['allow_redirects'], False)

    def test_without_a_key_nothing_is_sent(self):
        _, text, asked = _run(['example.com'], settings={})
        self.assertEqual(asked, [])
        self.assertTrue(text.startswith('Validin is not configured.'))

    def test_nothing_or_no_indicator_gets_no_reply(self):
        for params in ([], ['not an indicator'], ['fe80::1%`@all`']):
            with self.subTest(params=params):
                self.assertEqual(_run(params)[0::2], ({'messages': []}, []))


class AnswerTests(unittest.TestCase):
    def test_a_table_per_type_in_the_documented_order_nx_last(self):
        result, text, _ = _run(['example.com'], payload=DOMAIN)
        self.assertTrue(text.startswith('**Validin**\n\nValidin DNS history for `example.com` (domain):\n\n#### `A` (2 of 2), the latest first'))
        self.assertEqual([r.get('paragraph') for r in result['responses']], [
            None, '`A` (2 of 2), the latest first', '`AAAA` (1 of 1), the latest first', '`NS` (1 of 1), the latest first',
            '`WEIRD` (1 of 1), the latest first', '`NX` (1 of 1), the latest first'])

    def test_the_latest_first_with_dates(self):
        rows = _table(_run(['example.com'], payload=DOMAIN)[0], 1)
        self.assertEqual([(r['Value']['value'], r['First Seen']['value'], r['Last Seen']['value']) for r in rows],
                         [('192.0.2.2', '2026-01-01', '2026-01-03'), ('192.0.2.1', '2025-12-22', '2025-12-27')])

    def test_a_time_that_is_not_a_number_is_shown_as_it_is(self):
        answer = {'records': {'A': [_rec('192.0.2.1', 'ip4', '2026-01-01T00:00:00+00:00', None)]}}
        row, = _table(_run(['example.com'], payload=answer)[0], 1)
        self.assertEqual((row['First Seen']['value'], row['Last Seen']['value']), ('2026-01-01T00:00:00+00:00', '-'))

    def test_values_are_typed_by_their_shape_so_they_are_defanged(self):
        result, text, _ = _run(['example.com'], payload=DOMAIN)
        self.assertEqual([_table(result, i)[0]['Value'].get('stixtype') for i in range(1, 6)],
                         ['ipv4-addr', 'ipv6-addr', 'domain-name', None, None])
        self.assertIn('| `ns1[.]example.net` |', text)

    def test_the_name_only_when_it_is_not_the_value_asked_about(self):
        self.assertNotIn('Name', _table(_run(['example.com'], payload=DOMAIN)[0], 1)[0])
        answer = {'records': {'A': [_rec('192.0.2.1', 'ip4', JAN_2026, JAN_2026, key='www.example.com')]}}
        row, = _table(_run(['192.0.2.1'], payload=answer)[0], 1)
        self.assertEqual((row['Name']['value'], row['Name']['stixtype']), ('www.example.com', 'domain-name'))

    def test_records_past_the_limit_are_counted(self):
        result = _run(['example.com'], payload=DOMAIN, settings=dict(KEY, MAX_RECORDS_PER_TYPE=1))[0]
        self.assertEqual(result['responses'][1]['paragraph'], '`A` (1 of 2), the latest first')
        self.assertEqual(result['responses'][1]['raw_markdown'], '_…1 more `A` record(s) not shown._')

    def test_an_answer_cut_off_at_validins_limit_says_so(self):
        _, text, _ = _run(['example.com'], payload=dict(DOMAIN, limited=True))
        self.assertTrue(text.endswith('_Validin cut the answer off at its limit: there are more records._'))

    def test_no_records(self):
        for payload in ({'records': {}}, {'records': {'A': []}}, {'records': {'A': ['x']}}):
            with self.subTest(payload=payload):
                self.assertEqual(_run(['example.com'], payload=payload)[1], 'Validin: no DNS history records for `example.com`.')


class FailureTests(unittest.TestCase):
    def test_a_refusal_with_validins_reason(self):
        _, text, _ = _run(['example.com'], status=403, payload={'error': 'Invalid Domain: "bad `domain`"', 'query_key': 'x'})
        self.assertEqual(text, 'Validin refused the lookup (HTTP 403): `Invalid Domain: "bad domain"`')

    def test_a_refusal_without_one(self):
        for status, payload in ((401, {}), (403, ValueError('html')), (403, [])):
            with self.subTest(status=status, payload=payload):
                self.assertEqual(_run(['example.com'], status=status, payload=payload)[1],
                                 f'Validin refused the lookup (HTTP {status}) — check the bearer token.')

    def test_other_statuses(self):
        for status, reply in ((429, 'Validin: rate-limited (HTTP 429). Try again later.'),
                              (404, 'Validin: no DNS history for `example.com` (domain).'),
                              (500, 'Validin returned HTTP 500.')):
            with self.subTest(status=status):
                self.assertEqual(_run(['example.com'], status=status, payload={})[1], reply)

    def test_an_answer_that_is_not_one(self):
        self.assertEqual(_run(['example.com'], payload=ValueError('html'))[1], 'Validin returned a non-JSON response.')
        self.assertEqual(_run(['example.com'], payload=[])[1], 'Validin: no DNS history records for `example.com`.')

    def test_a_request_that_raises_gets_a_reply_without_the_exception_text(self):
        self.assertEqual(_run(['example.com'], payload='raise')[1], 'The Validin lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
