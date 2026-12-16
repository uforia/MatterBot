"""hybridanalysis shows a hash as a card with its reports, network and related samples, and a search as a table."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

SHA = 'a3f1c0de9b7e4d2a8c6b5f4e3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a0'
OTHER = 'b4e2d1cf8a6f3e1b9d7c6a5f4e3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1'
MD5 = '0a1b2c3d4e5f60718293a4b5c6d7e8f9'
SHA1 = '0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d'
REPORT = {'id': '6578a1b2c3d4e5f6a7b8c9d0', 'environment_id': 160, 'environment_description': 'Windows 10 64 bit',
          'state': 'SUCCESS', 'error_type': None, 'error_origin': None, 'verdict': 'malicious'}
FOUND = {'sha256s': [SHA], 'reports': [REPORT]}
OVERVIEW = {'sha256': SHA, 'last_file_name': 'invoice.exe', 'other_file_name': ['invoice_copy.exe'], 'threat_score': 100,
            'verdict': 'malicious', 'size': 102400, 'type': 'PE32 executable', 'submitted_at': '2026-12-01T09:00:00+00:00',
            'analysis_start_time': '2026-12-01T09:01:00+00:00', 'tags': ['stealer'], 'vx_family': 'Trojan.Generic',
            'multiscan_result': 87, 'whitelisted': False}
SUMMARY = {'job_id': REPORT['id'], 'environment_description': 'Windows 10 64 bit', 'md5': MD5, 'sha1': SHA1, 'sha256': SHA,
           'submit_name': 'invoice.exe', 'verdict': 'malicious', 'threat_score': 100, 'av_detect': 87, 'vx_family': 'Trojan.Generic',
           'type': 'PE32 executable', 'size': 102400, 'tags': ['stealer'], 'domains': ['c2.example.net'], 'hosts': ['192.0.2.10'],
           'compromised_hosts': ['2001:db8::20'],
           'mitre_attcks': [{'tactic': 'Credential Access', 'technique': 'Credentials from Password Stores', 'attck_id': 'T1555'},
                            {'tactic': 'Discovery', 'technique': 'System Information Discovery', 'attck_id': 'T1082'},
                            {'tactic': 'Discovery', 'technique': 'not an ID', 'attck_id': 'x'}],
           'signatures': [{'threat_level': 1, 'threat_level_human': 'suspicious', 'name': 'Reads system information', 'category': 'General'},
                          {'threat_level': 2, 'threat_level_human': 'malicious', 'name': 'Reads browser credentials',
                           'category': 'Spyware', 'attck_id': 'T1555'}],
           'extracted_files': [{'name': 'dropped.dll', 'sha256': OTHER, 'threat_level_readable': 'malicious', 'av_matched': 40, 'av_total': 70}]}


def _terms(results, count=None):
    return {'search_terms': [], 'count': len(results) if count is None else count, 'result': results}


def _sample(sha256=OTHER, name='update.exe', verdict='malicious', **extra):
    sample = {'sha256': sha256, 'submit_name': name, 'verdict': verdict, 'threat_score': 95, 'av_detect': '70',
              'vx_family': 'Trojan.Generic', 'analysis_start_time': '2026-11-30T10:00:00+00:00',
              'environment_description': 'Windows 10 64 bit'}
    sample.update(extra)
    return sample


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


def _routes(**answers):
    """An answer for each kind of request: search (the hash search), overview, summary, and a search term's name."""
    def answer(method, path, data):
        if path == 'search/hash':
            return answers.get('search', FOUND)
        if path.startswith('overview/'):
            return answers.get('overview', OVERVIEW)
        if path.startswith('report/'):
            return answers.get('summary', SUMMARY)
        term = next(iter(data))
        return answers.get(term, _terms([]))
    return answer


def _run(params, answer=None, status=200, key='a-key', logged=None):
    """(the result, the requests as (method, path, params or form)). `answer` is a payload or a function of a request."""
    answer = _routes() if answer is None else answer
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.hybridanalysis.command')
        command.settings.APIURL['hybridanalysis']['key'] = key
        asked = []

        def send(method):
            def call(url, params=None, data=None, headers=None, allow_redirects=True, **kwargs):
                path = url.replace('https://hybrid-analysis.com/api/v2/', '')
                asked.append((method, path, dict(params or data or {})))
                assert allow_redirects is False, 'the key header must not follow a redirect'
                assert headers['api-key'] == key
                payload = answer(method, path, dict(params or data or {})) if callable(answer) else answer
                code = status(method, path) if callable(status) else status
                if isinstance(payload, BaseException) and not isinstance(payload, ValueError):
                    raise payload
                return _Answer(code, payload)
            return call

        command.requests.get, command.requests.post = send('GET'), send('POST')
        if logged is not None:
            command.log = type('Log', (), {'exception': staticmethod(lambda message, *a: logged.append(message))})()
        return command.process('@ha', 'soc', 'alice', list(params), [], None), asked


def _text(result):
    return '\n'.join(message['text'] for message in to_legacy(result)['messages'])


def _section(result, paragraph):
    return next(section for section in result['responses'] if str(section.get('paragraph', '')).startswith(paragraph))


def _fields(section, row=0):
    return {field['name']: field['value'] for field in section['records'][row]['fields']}


def _field(section, name, row=0):
    return next(field for field in section['records'][row]['fields'] if field['name'] == name)


class HashTests(unittest.TestCase):
    def test_a_hash_asks_the_hash_search_the_overview_a_report_and_two_related_searches(self):
        _, asked = _run([SHA])
        self.assertEqual(asked, [('GET', 'search/hash', {'hash': SHA}), ('GET', f'overview/{SHA}', {}),
                                 ('GET', f"report/{REPORT['id']}/summary", {}),
                                 ('POST', 'search/terms', {'similar_to': SHA}), ('POST', 'search/terms', {'context': SHA})])

    def test_an_md5_is_related_by_the_sha256_the_search_finds(self):
        _, asked = _run([MD5.upper()])
        self.assertEqual(asked[0], ('GET', 'search/hash', {'hash': MD5}))
        self.assertEqual(asked[-2:], [('POST', 'search/terms', {'similar_to': SHA}), ('POST', 'search/terms', {'context': SHA})])

    def test_a_sha512_is_a_hash(self):
        value = '0a1b2c3d4e5f6071' * 8
        _, asked = _run([value])
        self.assertEqual(asked[0], ('GET', 'search/hash', {'hash': value}))

    def test_the_sample_record(self):
        result, _ = _run([SHA])
        first = result['responses'][0]
        self.assertEqual(first['preamble'], f'Hybrid-Analysis on the SHA256 `{SHA}`:')
        self.assertEqual(first['tone'], 'danger')
        fields = _fields(first)
        self.assertEqual(fields['SHA256'], SHA)
        self.assertEqual(fields['MD5'], MD5)
        self.assertEqual(fields['SHA1'], SHA1)
        self.assertEqual(fields['Name'], 'invoice.exe')
        self.assertEqual(fields['Other Names'], 'invoice_copy.exe')
        self.assertEqual(fields['Verdict'], 'malicious')
        self.assertEqual(fields['Threat Score'], '100/100')
        self.assertEqual(fields['AV Detection'], '87%')
        self.assertEqual(fields['Size'], '102,400 bytes')
        self.assertEqual(fields['Family'], 'Trojan.Generic')
        self.assertEqual(fields['First Seen'], '2026-12-01T09:00:00+00:00')
        self.assertEqual(_field(first, 'SHA256')['stixtype'], 'file:hashes.SHA-256')
        self.assertEqual(_field(first, 'MD5')['stixtype'], 'file:hashes.MD5')
        self.assertNotIn('Whitelisted', fields)

    def test_without_an_overview_the_report_fills_the_record(self):
        result, _ = _run([SHA], _routes(overview=None), status=lambda method, path: 404 if path.startswith('overview/') else 200)
        fields = _fields(result['responses'][0])
        self.assertEqual(fields['Name'], 'invoice.exe')
        self.assertEqual(fields['AV Detection'], '87%')
        self.assertEqual(fields['Threat Score'], '100/100')

    def test_the_reports_table(self):
        failed = dict(REPORT, id='6578a1b2c3d4e5f6a7b8c9d1', state='ERROR', verdict=None,
                      environment_description='Linux (Ubuntu 20.04, 64 bit)')
        result, asked = _run([SHA], _routes(search={'sha256s': [SHA], 'reports': [failed, REPORT]}))
        reports = _section(result, 'Reports')
        self.assertEqual(reports['paragraph'], 'Reports (2 of 2)')
        self.assertEqual(_fields(reports, 1), {'Environment': 'Windows 10 64 bit', 'State': 'SUCCESS',
                                               'Verdict': 'malicious', 'Report': REPORT['id']})
        self.assertEqual(_fields(reports, 0)['Verdict'], '-')
        # The summary is of the report that succeeded.
        self.assertIn(('GET', f"report/{REPORT['id']}/summary", {}), asked)

    def test_no_report_summary_without_a_report_that_succeeded(self):
        result, asked = _run([SHA], _routes(search={'sha256s': [SHA], 'reports': [dict(REPORT, state='IN_PROGRESS')]}))
        self.assertFalse([path for _, path, _ in asked if path.startswith('report/')])
        self.assertFalse([s for s in result['responses'] if s.get('paragraph') == 'Network'])

    def test_the_network_each_value_typed(self):
        network = _section(_run([SHA])[0], 'Network')
        self.assertEqual(_fields(network)['Environment'], 'Windows 10 64 bit')
        self.assertEqual(_field(network, 'Domain')['stixtype'], 'domain-name')
        self.assertEqual(_field(network, 'Host')['stixtype'], 'ipv4-addr')
        self.assertEqual(_field(network, 'Compromised Host')['stixtype'], 'ipv6-addr')

    def test_the_network_is_limited(self):
        summary = dict(SUMMARY, domains=[f'host{i}.example.net' for i in range(30)])
        network = _section(_run([SHA], _routes(summary=summary))[0], 'Network')
        names = [field['name'] for field in network['records'][0]['fields']]
        self.assertEqual(names.count('Domain'), 25)
        self.assertEqual(_fields(network)['Domains'], 'and 5 more')

    def test_attck_techniques_by_id_and_only_ids(self):
        techniques = _section(_run([SHA])[0], 'ATT&CK techniques')
        self.assertEqual(techniques['paragraph'], 'ATT&CK techniques (2 of 2)')
        self.assertEqual([_fields(techniques, row)['ID'] for row in range(2)], ['T1082', 'T1555'])

    def test_signatures_worst_first_with_the_same_columns(self):
        signatures = _section(_run([SHA])[0], 'Signatures')
        self.assertEqual(signatures['paragraph'], 'Signatures (2 of 2, worst first)')
        self.assertEqual(_fields(signatures, 0), {'Level': 'malicious', 'Signature': 'Reads browser credentials',
                                                  'Category': 'Spyware', 'ATT&CK': 'T1555'})
        self.assertEqual(_fields(signatures, 1)['ATT&CK'], '-')

    def test_extracted_files(self):
        files = _section(_run([SHA])[0], 'Extracted files')
        self.assertEqual(_fields(files), {'Name': 'dropped.dll', 'SHA256': OTHER, 'Verdict': 'malicious', 'AV': '40/70'})

    def test_related_samples_without_the_sample_itself(self):
        answer = _routes(similar_to=_terms([_sample(), _sample(SHA, 'self.exe')]), context=_terms([_sample(name='parent.exe')]))
        related = _section(_run([SHA], answer)[0], 'Related samples')
        self.assertEqual(related['paragraph'], 'Related samples (2)')
        self.assertEqual([_fields(related, row)['Relation'] for row in range(2)], ['similar', 'context'])
        self.assertEqual(_fields(related, 1)['Name'], 'parent.exe')

    def test_a_refused_related_search_is_said_and_the_rest_stays(self):
        status = lambda method, path: 403 if method == 'POST' else 200  # noqa: E731
        answer = _routes(similar_to={'message': 'restricted'}, context={'message': 'restricted'})
        result, _ = _run([SHA], answer, status=status)
        text = _text(result)
        self.assertIn('_The search for samples similar to this one was not read: Hybrid-Analysis refused the API key '
                      '(HTTP 403): `restricted`_', text)
        self.assertIn('in the context of this one was not read', text)
        self.assertIn('Reads browser credentials', text)

    def test_every_answer_is_in_the_json_file(self):
        result, _ = _run([SHA])
        [upload] = result['uploads']
        self.assertTrue(upload['filename'].startswith('hybridanalysis-hash-'))
        answers = json.loads(upload['bytes'])
        self.assertEqual(sorted(answers), ['context', 'overview', 'search', 'similar_to', 'summary'])
        self.assertIn('_The JSON file has every answer._', _text(result))

    def test_tones(self):
        def tone(verdict, reports=('malicious',)):
            search = {'sha256s': [SHA], 'reports': [dict(REPORT, verdict=v) for v in reports]}
            return _run([SHA], _routes(search=search, overview=dict(OVERVIEW, verdict=verdict)))[0]['responses'][0]['tone']
        self.assertEqual(tone('malicious'), 'danger')
        self.assertEqual(tone('suspicious', ('no verdict',)), 'warning')
        self.assertEqual(tone('whitelisted', ('whitelisted',)), 'good')
        self.assertIsNone(tone('whitelisted', ('no specific threat',)))
        self.assertIsNone(tone('no specific threat', ('no verdict',)))

    def test_a_hash_no_sample_has(self):
        result, asked = _run([OTHER[:40]], _routes(search={'sha256s': [], 'reports': []}))
        self.assertEqual(_text(result), f'Hybrid-Analysis has no sample with the SHA1 `{OTHER[:40]}`.')
        self.assertEqual(len(asked), 1)

    def test_an_md5_no_sample_has_is_tried_as_an_import_hash(self):
        result, asked = _run([MD5], _routes(search={'sha256s': [], 'reports': []}, imp_hash=_terms([_sample()])))
        self.assertEqual(asked[-1], ('POST', 'search/terms', {'imp_hash': MD5}))
        self.assertEqual(result['responses'][0]['preamble'],
                         f'Hybrid-Analysis has no sample with the MD5 `{MD5}`, and finds 1 sample(s) with it as their import hash:')

    def test_a_sha256_no_sample_has_is_tried_as_an_authenticode_hash(self):
        _, asked = _run([SHA], _routes(search={'sha256s': [], 'reports': []}))
        self.assertEqual(asked[-1], ('POST', 'search/terms', {'authentihash': SHA}))

    def test_a_refused_second_guess_is_not_the_answer(self):
        status = lambda method, path: 403 if method == 'POST' else 200  # noqa: E731
        result, _ = _run([MD5], _routes(search={'sha256s': [], 'reports': []}), status=status)
        self.assertEqual(_text(result), f'Hybrid-Analysis has no sample with the MD5 `{MD5}`.')

    def test_an_answer_that_is_no_hash_search(self):
        for answer in ([{'sha256': SHA}], {'message': 'x'}, 'text'):
            with self.subTest(answer=answer):
                result, asked = _run([SHA], answer)
                self.assertEqual(_text(result), 'Hybrid-Analysis did not answer the hash search with a result.')
                self.assertEqual(len(asked), 1)

    def test_report_ids_that_are_no_ids_are_not_asked(self):
        search = {'sha256s': [SHA], 'reports': [dict(REPORT, id='../../admin')]}
        _, asked = _run([SHA], _routes(search=search))
        self.assertFalse([path for _, path, _ in asked if path.startswith('report/')])


class SearchTests(unittest.TestCase):
    def test_each_kind_of_value_is_its_search_term(self):
        for value, term, sent in (('192.0.2.10', 'host', '192.0.2.10'), ('2001:db8::1', 'host', '2001:db8::1'),
                                  ('Example.COM', 'domain', 'example.com'), ('example[.]com', 'domain', 'example.com'),
                                  ('https://www.example.com/Download/Invoice.PDF', 'url', 'https://www.example.com/Download/Invoice.PDF'),
                                  ('hxxps://www.example.com/a', 'url', 'https://www.example.com/a'),
                                  ('3072:Ab12Cd34:Ef56Gh78', 'ssdeep', '3072:Ab12Cd34:Ef56Gh78'),
                                  ('nemucod', 'vx_family', 'nemucod')):
            with self.subTest(value=value):
                _, asked = _run([value], _terms([]))
                self.assertEqual(asked, [('POST', 'search/terms', {term: sent})])

    def test_nothing_found(self):
        result, _ = _run(['example.com'], _terms([]))
        self.assertEqual(_text(result), 'Hybrid-Analysis finds no sample for the domain `example.com`.')

    def test_the_samples_table(self):
        result, _ = _run(['example.com'], _terms([_sample(), _sample(SHA, 'readme.txt', 'no specific threat', vx_family=None)]))
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Hybrid-Analysis finds 2 sample(s) for the domain `example.com`:')
        self.assertEqual(section['render'], 'table')
        self.assertEqual(section['tone'], 'danger')
        self.assertEqual(_fields(section), {'SHA256': OTHER, 'Name': 'update.exe', 'Verdict': 'malicious', 'Threat Score': '95/100',
                                            'AV Detection': '70%', 'Family': 'Trojan.Generic', 'Analysed': '2026-11-30T10:00:00+00:00',
                                            'Environment': 'Windows 10 64 bit'})
        self.assertEqual(_fields(section, 1)['Family'], '-')
        self.assertNotIn('uploads', result)

    def test_more_samples_than_the_table_shows(self):
        result, _ = _run(['example.com'], _terms([_sample(name=f'file{i}.exe') for i in range(12)], count=40))
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Hybrid-Analysis finds 40 sample(s) for the domain `example.com`, the first 10:')
        self.assertEqual(len(section['records']), 10)
        self.assertEqual(section['raw_markdown'], '_The JSON file has the rest._')
        self.assertTrue(result['uploads'][0]['filename'].startswith('hybridanalysis-domain-'))

    def test_the_documented_array_of_one_search_result(self):
        result, _ = _run(['example.com'], [_terms([_sample()])])
        self.assertEqual(_fields(result['responses'][0])['Name'], 'update.exe')

    def test_an_answer_that_is_no_search_result(self):
        result, _ = _run(['example.com'], {'message': 'x'})
        self.assertEqual(_text(result), 'Hybrid-Analysis did not answer the search with a result.')

    def test_a_suspicious_table_is_amber(self):
        result, _ = _run(['example.com'], _terms([_sample(verdict='suspicious')]))
        self.assertEqual(result['responses'][0]['tone'], 'warning')


class FailureTests(unittest.TestCase):
    def test_without_a_key_no_request(self):
        for key in (None, '', '<your-api-key>'):
            with self.subTest(key=key):
                result, asked = _run([SHA], key=key)
                self.assertEqual(_text(result), 'Hybrid-Analysis is not configured. Set `key` in `settings.py` (https://www.hybrid-analysis.com/).')
                self.assertEqual(asked, [])

    def test_without_a_value(self):
        result, asked = _run([])
        self.assertIn('give a hash', _text(result))
        self.assertEqual(asked, [])

    def test_a_refusal_stops_the_lookup(self):
        result, asked = _run([SHA], {'message': 'Your API key is incompatible with API v2.'}, status=403)
        self.assertEqual(_text(result), 'Hybrid-Analysis refused the API key (HTTP 403): `Your API key is incompatible with API v2.`')
        self.assertEqual(len(asked), 1)

    def test_a_rate_limit_and_a_server_error(self):
        self.assertEqual(_text(_run(['example.com'], {}, status=429)[0]), 'Hybrid-Analysis is rate-limiting this key (HTTP 429).')
        self.assertEqual(_text(_run(['example.com'], ValueError('html'), status=502)[0]),
                         'Hybrid-Analysis did not answer the lookup (HTTP 502).')

    def test_an_answer_that_is_not_json(self):
        self.assertEqual(_text(_run([SHA], ValueError('html'))[0]),
                         'Hybrid-Analysis answered with something that is not JSON (HTTP 200).')

    def test_an_error_is_logged_and_said(self):
        logged = []
        result, _ = _run([SHA], ConnectionError('down'), logged=logged)
        self.assertEqual(_text(result), 'The Hybrid-Analysis lookup failed; see the bot log for details.')
        self.assertEqual(logged, ['hybridanalysis module error'])


if __name__ == '__main__':
    unittest.main()
