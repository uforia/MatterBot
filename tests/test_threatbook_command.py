"""The threatbook module on ThreatBook's Community IP report.

The answers here are built from the Community API as ThreatBook documents it
(https://docs.threatbook.io/api-reference/enrichment/ip-report-v1: POST
/v1/community/ip with `apikey` and `resource` in the query string; msg, data
and response_code in the answer), with values reserved for documentation.
None of them was recorded from the API.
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

URL = 'https://api.threatbook.io/v1/community/ip'
CERT = {'protocol': 'https', 'port': 443, 'digital_certificate': {
    'sha256': 'ab' * 32, 'subject': 'www.example.com', 'issuer': 'Example CA', 'status': '0', 'revoked': False,
    'begin': '2026-01-02', 'end': '2027-01-02', 'status_desc': 'Valid'}}
DATA = {
    'summary': {'judgements': ['Scanner'], 'whitelist': False, 'first_seen': '2026-01-02', 'last_seen': '2026-12-01'},
    'basic': {'carrier': 'Example Carrier', 'location': {'country': 'Netherlands', 'province': 'Noord-Holland',
                                                         'city': 'Amsterdam', 'country_code': 'NL'}},
    'asn': {'rank': 2, 'info': 'EXAMPLE-AS, NL', 'number': 64496},
    'ports': [{'port': 443, 'module': 'https', 'product': 'nginx', 'version': '1.25', 'detail': ''}],
    'cas': [CERT], 'IP': '192.0.2.10'}


def _answer(**data):
    return {'msg': 'Success', 'response_code': 200, 'data': dict(DATA, **data)}


def _run(params, status=200, body=None, key='tb-key-123', settings=None, logs=None, command='@threatbook', module_globals=None):
    """Returns (the result, its text, requests made); with `logs`, a list, what the module logged goes in it."""
    with harness._isolated(REPO_ROOT):
        module = importlib.import_module('commands.threatbook.command')
        module.settings.APIURL['threatbook']['key'] = key
        for name, value in (settings or {}).items():
            setattr(module.settings, name, value)
        for name, value in (module_globals or {}).items():
            setattr(module, name, value)
        asked = []

        def post(url=None, params=None, **kwargs):
            asked.append({'url': url, 'params': dict(params or {}), 'redirects': kwargs.get('allow_redirects')})
            if isinstance(body, BaseException) and not isinstance(body, ValueError):
                raise body
            return harness._Response(status, _answer() if body is None else body)

        def get(*args, **kwargs):
            raise AssertionError('ThreatBook documents the IP report as a POST')

        module.requests.post, module.requests.get = post, get
        if logs is None:
            result = module.process(command, 'soc', 'alice', list(params), [], None)
        else:
            # The harness turns logging off.
            logging.disable(logging.NOTSET)
            with unittest.TestCase().assertLogs('MatterBot', 'WARNING') as caught:  # WARNING and above
                result = module.process(command, 'soc', 'alice', list(params), [], None)
            logs.extend(caught.output)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section, row=0):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][row]['fields']]


class ReportTests(unittest.TestCase):
    def test_an_address_gets_the_community_ip_report(self):
        result, _, asked = _run(['192.0.2.10'])
        self.assertEqual(asked, [{'url': URL, 'params': {'apikey': 'tb-key-123', 'resource': '192.0.2.10'},
                                  'redirects': False}])
        self.assertEqual(validate_structured(result), [])
        self.assertEqual(result['source'], 'ThreatBook')
        report, ports, certificates = result['responses']
        self.assertEqual((report['preamble'], report['render'], report.get('tone')),
                         ('ThreatBook Community IP report for `192.0.2.10`:', 'kv', None))
        self.assertEqual(_fields(report), [
            ('IP', '192.0.2.10', 'ipv4-addr'), ('Judgements', 'Scanner', None), ('Whitelisted', 'no', None),
            ('First seen', '2026-01-02', None), ('Last seen', '2026-12-01', None),
            ('Country', ':flag-nl: `Netherlands`', 'x-mb:markdown'), ('Place', 'Amsterdam, Noord-Holland', None),
            ('Carrier', 'Example Carrier', None), ('AS', 'AS64496 EXAMPLE-AS, NL', None),
            ('ThreatBook', '[IP report](https://x.threatbook.com/v5/ip/192.0.2.10)', 'x-mb:markdown')])
        self.assertEqual((ports['paragraph'], ports['render']), ('Open ports (1)', 'table'))
        self.assertEqual(_fields(ports), [('Port', '443', None), ('Service', 'https', None), ('Product', 'nginx 1.25', None)])
        self.assertEqual((certificates['paragraph'], certificates['render']), ('Certificates (1)', 'table'))
        self.assertEqual(_fields(certificates), [
            ('Port', '443', None), ('Subject', 'www.example.com', 'domain-name'), ('Issuer', 'Example CA', None),
            ('Valid', '2026-01-02 to 2027-01-02', None), ('Status', 'Valid', None), ('SHA-256', 'ab' * 32, None)])

    def test_an_ipv6_address_and_a_defanged_one(self):
        for value, sent, stixtype in (('2001:db8::1', '2001:db8::1', 'ipv6-addr'), ('192[.]0[.]2[.]10', '192.0.2.10', 'ipv4-addr')):
            with self.subTest(value=value):
                result, _, asked = _run([value])
                self.assertEqual(asked[0]['params']['resource'], sent)
                self.assertEqual(_fields(result['responses'][0])[0], ('IP', sent, stixtype))

    def test_a_whitelisted_address_is_green(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer(summary={'judgements': [], 'whitelist': True}))
        report = result['responses'][0]
        self.assertEqual(report['tone'], 'good')
        self.assertEqual(_fields(report)[1:3], [('Judgements', 'none', None), ('Whitelisted', 'yes', None)])

    def test_judgements_past_the_limit_are_counted(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer(summary={'judgements': ['A', 'B', 'C', 'D']}),
                            settings={'MAX_JUDGMENTS': 2})
        self.assertEqual(_fields(result['responses'][0])[1], ('Judgements', 'A, B (+2)', None))

    def test_rows_past_the_limits_are_counted_not_shown(self):
        ports = [dict(DATA['ports'][0], port=port) for port in range(5)]
        result, _, _ = _run(['192.0.2.10'], body=_answer(ports=ports, cas=[CERT] * 3),
                            settings={'MAX_PORTS': 2, 'MAX_CERTIFICATES': 1})
        _, ports_section, certificates = result['responses']
        self.assertEqual((ports_section['paragraph'], len(ports_section['records'])), ('Open ports (2 of 5)', 2))
        self.assertEqual((certificates['paragraph'], len(certificates['records'])), ('Certificates (1 of 3)', 1))

    def test_no_ports_or_certificates_no_tables(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer(ports=[], cas=None))
        self.assertEqual(len(result['responses']), 1)

    def test_a_certificate_without_its_description_or_revoked(self):
        cert = {'port': 8443, 'digital_certificate': {'subject': 'Example Org', 'status': '1', 'revoked': True,
                                                      'start': '2025-01-01', 'end': '2026-01-01'}}
        result, _, _ = _run(['192.0.2.10'], body=_answer(cas=[cert]))
        self.assertEqual(_fields(result['responses'][2]), [
            ('Port', '8443', None), ('Subject', 'Example Org', None), ('Issuer', '', None),
            ('Valid', '2025-01-01 to 2026-01-01', None), ('Status', 'expired, revoked', None), ('SHA-256', '', None)])

    def test_what_is_missing_or_no_text_is_left_out(self):
        data = {'summary': {'judgements': [{'x': 1}, 'Scanner'], 'whitelist': 'no', 'first_seen': ''},
                'basic': {'location': {'country': ''}}, 'asn': {'number': True, 'info': 'EXAMPLE-AS'}, 'ports': 'x', 'cas': {}}
        result, _, _ = _run(['192.0.2.10'], body={'msg': 'Success', 'response_code': 200, 'data': data})
        self.assertEqual(len(result['responses']), 1)
        self.assertEqual([name for name, _, _ in _fields(result['responses'][0])], ['IP', 'Judgements', 'AS', 'ThreatBook'])
        self.assertEqual(_fields(result['responses'][0])[1:3], [('Judgements', 'Scanner', None), ('AS', 'EXAMPLE-AS', None)])

    def test_a_country_code_that_is_no_code_gets_no_flag(self):
        result, _, _ = _run(['192.0.2.10'], body=_answer(basic={'location': {'country': 'Netherlands', 'country_code': 'N`L'}}))
        self.assertIn(('Country', 'Netherlands', None), _fields(result['responses'][0]))


class InputTests(unittest.TestCase):
    def test_what_is_no_address_gets_the_usage_or_under_ioc_nothing(self):
        usage = "Usage: `@threatbook <IP address>`. ThreatBook's Community API takes IP addresses only."
        for params in ([], ['example.com'], ['d41d8cd98f00b204e9800998ecf8427e'], ['fe80::1%`x`'], ['192.0.2.300']):
            with self.subTest(params=params):
                _, text, asked = _run(params)
                self.assertEqual((text, asked), (usage, []))
                result, text, asked = _run(params, command='@ioc')
                self.assertEqual((result, asked), ({'messages': []}, []))

    def test_no_request_without_a_key(self):
        for key in ('<your-threatbook-api-key-here>', '', None):
            with self.subTest(key=key):
                _, text, asked = _run(['192.0.2.10'], key=key)
                self.assertEqual((text, asked), (
                    'ThreatBook is not configured. Set `key` in `settings.py` (free tier at https://threatbook.io/).', []))

    def test_the_handled_types(self):
        with harness._isolated(REPO_ROOT):
            module = importlib.import_module('commands.threatbook.command')
            self.assertEqual(module.process.accepts, ('ip', 'ipv6'))


class RefusalTests(unittest.TestCase):
    def test_threatbooks_own_reason_is_shown_cleaned(self):
        for status in (200, 400, 429):
            with self.subTest(status=status):
                _, text, _ = _run(['192.0.2.10'], status=status,
                                  body={'msg': 'Beyond `daily`|\nquotas', 'response_code': 429})
                self.assertEqual(text, 'ThreatBook refused the lookup: `Beyond  daily  quotas` (code 429).')

    def test_a_status_without_a_reason(self):
        for status, expected in ((401, 'ThreatBook: authentication failed — check the API key and the access IP bound to it.'),
                                 (429, 'ThreatBook: rate-limited or over quota (HTTP 429); the free tier has 50 IP reports a day.'),
                                 (502, 'ThreatBook returned HTTP 502.')):
            with self.subTest(status=status):
                _, text, _ = _run(['192.0.2.10'], status=status, body='<html>')
                self.assertEqual(text, expected)

    def test_an_answer_without_data(self):
        for body in ('<html>', ['list'], {'msg': 'Success', 'response_code': 200}, {'data': DATA}):
            with self.subTest(body=body):
                _, text, _ = _run(['192.0.2.10'], body=body)
                if isinstance(body, dict) and 'data' in body:
                    self.assertTrue(text.startswith('**ThreatBook**'))
                else:
                    self.assertEqual(text, 'ThreatBook: unrecognised response shape.')

    def test_a_reply_that_cannot_be_built_is_logged_and_said(self):
        def broken(address, data):
            raise TypeError('an answer shape nobody foresaw')
        logs = []
        _, text, _ = _run(['192.0.2.10'], logs=logs, module_globals={'_report': broken})
        self.assertEqual(text, 'The ThreatBook lookup failed; see the bot log for details.')
        self.assertTrue(logs and logs[0].startswith('ERROR:MatterBot:threatbook reply failed'))

    def test_a_failed_request_logs_no_url_and_no_key(self):
        logs = []
        error = harness._RequestException('POST https://api.threatbook.io/v1/community/ip?apikey=tb-key-123')
        _, text, _ = _run(['192.0.2.10'], body=error, logs=logs)
        self.assertEqual(text, 'The ThreatBook lookup failed; see the bot log for details.')
        self.assertEqual(logs, ['WARNING:MatterBot:threatbook request failed: _RequestException'])


if __name__ == '__main__':
    unittest.main()
