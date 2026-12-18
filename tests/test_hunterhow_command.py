"""The hunterhow module on the Hunter.how search API.

The answers here are built from the search API as Hunter.how documents it
(https://hunter.how/search-api: the request's parameters, the answer and the
fields a Starter account may ask for), with values reserved for documentation.
None of them was recorded from the API.
"""

import base64
import datetime
import importlib
import logging
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy, validate_structured  # noqa: E402

URL = 'https://api.hunter.how/search'
FIELDS = 'ip,port,domain,protocol,web_title,country,asn,as_name,as_org'
WEB = {'as_name': 'EXAMPLE-AS', 'as_org': 'Example Org', 'asn': '64496', 'country': 'Netherlands',
       'domain': 'www.example.com', 'ip': '192.0.2.10', 'port': '443', 'protocol': 'https', 'web_title': 'Example Domain'}
SSH = {'as_org': 'Example Org', 'asn': '64496', 'country': 'Netherlands', 'domain': '', 'ip': '192.0.2.10',
       'port': '22', 'protocol': 'ssh', 'web_title': ''}


def _answer(rows, total=None):
    return {'code': 200, 'message': 'success',
            'data': {'total': len(rows) if total is None else total, 'list': rows}}


ANSWER = _answer([WEB, SSH])


def _run(params, status=200, body=None, key='hh-key-123', settings=None, logs=None):
    """Returns (the result, its text, requests made); with `logs`, a list, what the module logged goes in it."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.hunterhow.command')
        command.settings.APIURL['hunterhow']['key'] = key
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url=None, params=None, **kwargs):
            asked.append({'url': url, 'params': dict(params or {}), 'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, ANSWER if body is None else body)

        command.requests.get = get
        if logs is None:
            result = command.process('@hunterhow', 'soc', 'alice', list(params), [], None)
        else:
            # The harness turns logging off.
            logging.disable(logging.NOTSET)
            with unittest.TestCase().assertLogs('MatterBot', 'WARNING') as caught:
                result = command.process('@hunterhow', 'soc', 'alice', list(params), [], None)
            logs.extend(caught.output)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _query(asked):
    return base64.urlsafe_b64decode(asked['params']['query']).decode('utf-8')


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


class SearchTests(unittest.TestCase):
    def test_an_address_is_searched_over_the_last_days_with_the_fields_shown(self):
        result, _, asked = _run(['192.0.2.10'])
        today = datetime.datetime.now(datetime.timezone.utc).date()
        self.assertEqual(len(asked), 1)
        self.assertEqual((asked[0]['url'], asked[0]['redirects']), (URL, False))
        self.assertEqual(asked[0]['params'], {
            'api-key': 'hh-key-123', 'query': base64.urlsafe_b64encode(b'ip="192.0.2.10"').decode(),
            'start_time': (today - datetime.timedelta(days=30)).isoformat(), 'end_time': today.isoformat(),
            'page': 1, 'page_size': 10, 'fields': FIELDS})
        self.assertEqual(validate_structured(result), [])
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']),
                         ('Hunter.how records for IP `192.0.2.10` in the last 30 days (2):', 'table'))
        self.assertEqual(_fields(section, 0), [
            ('IP', '192.0.2.10', 'ipv4-addr'), ('Port', '443', None), ('Protocol', 'https', None),
            ('Domain', 'www.example.com', 'domain-name'), ('Title', 'Example Domain', None),
            ('Country', 'Netherlands', None), ('AS', 'AS64496 EXAMPLE-AS', None)])
        # Without an AS name, the AS organisation; an empty domain stays empty.
        self.assertEqual(_fields(section, 1)[3], ('Domain', '', 'domain-name'))
        self.assertEqual(_fields(section, 1)[6], ('AS', 'AS64496 Example Org', None))

    def test_a_defanged_url_is_searched_as_its_domain(self):
        result, _, asked = _run(['hxxps://www[.]Example[.]com/login'])
        self.assertEqual(_query(asked[0]), 'domain="www.example.com"')
        self.assertTrue(result['responses'][0]['preamble'].startswith('Hunter.how records for domain `www.example.com` '))

    def test_an_ipv6_address_is_searched_in_its_short_form(self):
        rows = [dict(WEB, ip='2001:db8::1')]
        result, _, asked = _run(['2001:0db8:0000:0000:0000:0000:0000:0001'], body=_answer(rows))
        self.assertEqual(_query(asked[0]), 'ip="2001:db8::1"')
        self.assertEqual(_fields(result['responses'][0])[0], ('IP', '2001:db8::1', 'ipv6-addr'))

    def test_an_ipv6_address_with_a_zone_is_refused_not_echoed(self):
        for value in ('fe80::1%`x`', 'fe80::1%eth0', 'hxxps://fe80::1%eth0/path'):
            with self.subTest(value=value):
                _, text, asked = _run([value])
                self.assertEqual((text, asked), ('Hunter.how: an IPv6 address with a zone (`%`) is no indicator.', []))

    def test_a_query_in_hunter_syntax_with_a_percent_sign_is_still_sent(self):
        _, _, asked = _run(['title="100%"'])
        self.assertEqual(_query(asked[0]), 'title="100%"')

    def test_a_query_in_hunter_syntax_is_sent_as_it_is_and_not_echoed(self):
        result, text, asked = _run(['port="22"', '&&', 'country="NL"'])
        self.assertEqual(_query(asked[0]), 'port="22" && country="NL"')
        self.assertTrue(result['responses'][0]['preamble'].startswith('Hunter.how records for the query given '))
        self.assertNotIn('country=', text)

    def test_the_query_is_sent_in_url_safe_base64(self):
        _, _, asked = _run(['title="???"'])
        self.assertEqual(asked[0]['params']['query'], 'dGl0bGU9Ij8_PyI=')

    def test_an_ip_value_hunter_gives_that_is_no_address_has_no_type(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer([dict(WEB, ip='not-an-address')]))
        self.assertEqual(_fields(result['responses'][0])[0], ('IP', 'not-an-address', None))

    def test_the_page_asked_for_is_the_smallest_hunter_takes_that_holds_the_rows(self):
        for most, size in ((8, 10), (15, 20), (50, 50), (500, 100)):
            with self.subTest(most=most):
                _, _, asked = _run(['192.0.2.10'], settings={'MAX_RECORDS': most})
                self.assertEqual(asked[0]['params']['page_size'], size)

    def test_rows_past_max_records_are_counted_not_shown(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer([WEB] * 5, total=40), settings={'MAX_RECORDS': 3})
        section = result['responses'][0]
        self.assertEqual(len(section['records']), 3)
        self.assertTrue(section['preamble'].endswith('in the last 30 days (3 of 40):'))

    def test_days_sets_how_far_back_hunter_searches(self):
        result, _, asked = _run(['192.0.2.10'], settings={'DAYS': 7})
        today = datetime.datetime.now(datetime.timezone.utc).date()
        self.assertEqual(asked[0]['params']['start_time'], (today - datetime.timedelta(days=7)).isoformat())
        self.assertIn('in the last 7 days', result['responses'][0]['preamble'])

    def test_no_records(self):
        _, text, _ = _run(['192.0.2.10'], body=_answer([]))
        self.assertEqual(text, 'Hunter.how has no records for IP `192.0.2.10` in the last 30 days.')


class RefusalTests(unittest.TestCase):
    def test_hunters_own_reason_is_shown_cleaned(self):
        for status in (200, 400):
            with self.subTest(status=status):
                _, text, _ = _run(['192.0.2.10'], status=status,
                                  body={'code': 4001, 'message': 'bad `query`|\nhere', 'data': None})
                self.assertEqual(text, 'Hunter.how refused the query: `bad  query  here` (code 4001).')

    def test_a_status_without_a_reason(self):
        for status, expected in ((401, 'Hunter.how: authentication failed — check `key`.'),
                                 (403, 'Hunter.how: authentication failed — check `key`.'),
                                 (429, 'Hunter.how: rate-limited (HTTP 429): one request per two seconds, and a monthly quota.'),
                                 (502, 'Hunter.how returned HTTP 502.')):
            with self.subTest(status=status):
                _, text, _ = _run(['192.0.2.10'], status=status, body='<html>')
                self.assertEqual(text, expected)

    def test_an_answer_that_is_no_json_or_no_success(self):
        for body in ('<html>', ['list'], {'data': {'list': [WEB]}}):
            with self.subTest(body=body):
                _, text, _ = _run(['192.0.2.10'], body=body)
                self.assertEqual(text, 'Hunter.how: unrecognised response shape.')

    def test_a_failed_request_logs_no_url_and_no_key(self):
        # The fake requests module's RequestException.
        error = harness._RequestException('GET https://api.hunter.how/search?api-key=hh-key-123')
        logs = []
        _, text, _ = _run(['192.0.2.10'], body=error, logs=logs)
        self.assertEqual(text, 'The Hunter.how lookup failed; see the bot log for details.')
        self.assertEqual(logs, ['WARNING:MatterBot:hunter.how request failed: _RequestException'])

    def test_no_request_without_a_key_or_a_query(self):
        for params, key, expected in (
                (['192.0.2.10'], '<your-hunterhow-api-key-here>',
                 'Hunter.how is not configured. Set `key` in `settings.py` (https://hunter.how/).'),
                (['192.0.2.10'], '', 'Hunter.how is not configured. Set `key` in `settings.py` (https://hunter.how/).'),
                ([], 'hh-key-123', 'Usage: `@hunterhow <IP|domain|hunter-query>`.'),
                (['a\x00b'], 'hh-key-123',
                 'Hunter.how: the query has control characters or is longer than 512 characters.'),
                (['x' * 513], 'hh-key-123',
                 'Hunter.how: the query has control characters or is longer than 512 characters.')):
            with self.subTest(params=params[:1], key=key):
                _, text, asked = _run(params, key=key)
                self.assertEqual((text, asked), (expected, []))


if __name__ == '__main__':
    unittest.main()
