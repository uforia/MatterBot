"""triage shows a search as a table and a sample's overview report as a card, and answers every failed request once."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

BASE = 'https://private.tria.ge/api/v0'
SHA = 'a3f1c0de9b7e4d2a8c6b5f4e3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a0'
MD5 = '0a1b2c3d4e5f60718293a4b5c6d7e8f9'
SAMPLE_ID = '261201-abcd123456'


def _sample(number=0, **extra):
    sample = {'id': f'2612{number:02d}-abcd123456', 'private': False, 'status': 'reported', 'kind': 'file',
              'filename': 'invoice.exe', 'tasks': [{'id': 'behavioral1', 'status': 'reported'}],
              'submitted': '2026-12-01T09:00:00Z', 'completed': '2026-12-01T09:05:00Z'}
    sample.update(extra)
    return sample


OVERVIEW = {
    'version': '0.3.1',
    'sample': {'id': SAMPLE_ID, 'score': 7, 'submitted': '2026-12-01T09:00:00Z', 'completed': '2026-12-01T09:05:00Z',
               'target': 'invoice.exe', 'size': 102400, 'md5': MD5.upper(), 'sha256': SHA, 'filetype': 'PE32 executable',
               'iocs': {'domains': ['c2.example.net']}},
    'analysis': {'score': 10, 'family': ['examplestealer'], 'tags': ['family:examplestealer', 'stealer']},
    'targets': [{'tasks': ['behavioral1'], 'iocs': {'domains': ['c2.example.net', 'cdn.example.org'], 'ips': ['192.0.2.10'],
                                                     'urls': ['http://c2.example.net/gate.php']}, 'signatures': []}],
    'signatures': [{'name': 'Credentials from password stores', 'score': 6, 'ttp': ['T1555', 'T1555.003']},
                   {'name': 'Examplestealer', 'score': 10},
                   {'name': 'Reads system information', 'score': 3, 'ttp': ['T1082', 'not a ttp']}],
    'extracted': [{'tasks': ['behavioral1'],
                   'config': {'family': 'examplestealer', 'botnet': 'demo', 'version': '1.0',
                              'c2': ['https://c2.example.net/gate.php', '192.0.2.10:443', '[2001:db8::1]:8443', 'c2.example.org:80'],
                              'mutex': ['examplemutex'], 'wallet': ['0x0000000000000000000000000000000000000000']}},
                  {'tasks': ['behavioral1'], 'dropper': {'family': 'exampledropper', 'language': 'js', 'source': 'x',
                                                         'deobfuscated': 'y',
                                                         'urls': [{'type': 'download', 'url': 'http://cdn.example.org/a.bin'}]}}]}


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @property
    def content(self):
        return self._payload if isinstance(self._payload, bytes) else json.dumps(self._payload).encode()

    def json(self):
        if isinstance(self._payload, (Exception, bytes)):
            raise ValueError('not JSON')
        return json.loads(json.dumps(self._payload))


def _run(params, answer=None, status=200, key='a-key', url=BASE + '/', limits=None, logged=None, cap=50):
    """(the result, the requests as (path, params)). `answer` is a payload or a function of (path, params)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.triage.command')
        command.settings.APIURL['triage'].update({'key': key, 'url': url, 'apilimit': 200, 'limit': 1000})
        command.settings.APIURL['triage'].update(limits or {})
        asked = []

        def get(address, params=None, headers=None, allow_redirects=True, **kwargs):
            path = address.replace('https://private.tria.ge/api', '')
            asked.append((path, dict(params or {})))
            assert len(asked) < cap, 'too many requests'
            assert allow_redirects is False
            assert headers['Authorization'] == f'Bearer {key}'
            payload = answer(path, dict(params or {})) if callable(answer) else answer
            code = status(path) if callable(status) else status
            if isinstance(payload, BaseException):
                raise payload
            return _Answer(code, payload)

        command.requests.get = get
        if logged is not None:
            command.log = type('Log', (), {'exception': staticmethod(lambda message, *a: logged.append(message))})()
        return command.process('@triage', 'soc', 'alice', list(params), [], None), asked


def _overview(path, params):
    return b'MZ sample bytes' if path.endswith('/sample') else OVERVIEW


def _text(result):
    return '\n'.join(message['text'] for message in to_legacy(result)['messages'])


def _fields(section, row=0):
    return {field['name']: field['value'] for field in section['records'][row]['fields']}


def _all(section, name, row=0):
    return [field for field in section['records'][row]['fields'] if field['name'] == name]


def _section(result, paragraph):
    return next(section for section in result['responses'] if str(section.get('paragraph', '')).startswith(paragraph))


class QueryTests(unittest.TestCase):
    def test_each_kind_of_value_is_its_search(self):
        for words, search in ((['query:192.0.2.10'], 'ip:192.0.2.10'), (['query:2001:db8::1'], 'ip:2001:db8::1'),
                              (['query:Example.COM'], 'domain:example.com'), ([f'query:{MD5.upper()}'], f'md5:{MD5}'),
                              ([f'query:{SHA[:40]}'], f'sha1:{SHA[:40]}'), ([f'query:{SHA}'], f'sha256:{SHA}'),
                              ([f'query:{SHA}{SHA}'], f'sha512:{SHA}{SHA}'),
                              (['query:https://www.example.com/a?b=1&c=2'], 'url:www.example.com/a?b=1&c=2'),
                              (['query:hxxp://www.example[.]com/x'], 'url:www.example.com/x'),
                              (['query:0x0000000000000000000000000000000000000000'], 'wallet:0x0000000000000000000000000000000000000000'),
                              (['query:nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3'],
                               'wallet:nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3'),
                              (['192.0.2.10'], 'ip:192.0.2.10'),
                              (['query:192.0.2.10', 'filter:family:emotet', 'and', 'from:2026-12-01'],
                               'ip:192.0.2.10 and family:emotet and from:2026-12-01'),
                              (['filter:family:emotet'], 'family:emotet'),
                              (['filter:family:emotet', 'query:example.com'], 'domain:example.com and family:emotet')):
            with self.subTest(words=words):
                _, asked = _run(words, {'data': [], 'next': None})
                self.assertEqual(asked, [('/v0/search', {'query': search, 'limit': 200})])

    def test_a_sample_id_is_its_overview_report_on_v1_and_its_file_on_v0(self):
        _, asked = _run([f'query:{SAMPLE_ID.upper()}'], _overview)
        self.assertEqual(asked, [(f'/v1/samples/{SAMPLE_ID}/overview.json', {}), (f'/v0/samples/{SAMPLE_ID}/sample', {})])

    def test_an_api_address_without_v0_is_kept(self):
        _, asked = _run([f'query:{SAMPLE_ID}'], _overview, url='https://private.tria.ge/api/')
        self.assertEqual(asked[0][0], f'/samples/{SAMPLE_ID}/overview.json')

    def test_a_value_that_is_no_indicator(self):
        result, asked = _run(['query:not an indicator'])
        self.assertEqual(_text(result), 'Tria.ge: `not an indicator` is not a sample ID, a hash, an address, a domain, a URL or a wallet.')
        self.assertEqual(asked, [])

    def test_without_words(self):
        for words in ([], ['query:'], ['filter:']):
            with self.subTest(words=words):
                result, asked = _run(words)
                self.assertIn('give a sample ID', _text(result))
                self.assertEqual(asked, [])

    def test_without_a_key_no_request(self):
        for key in (None, '', '<your-key>'):
            with self.subTest(key=key):
                result, asked = _run(['query:192.0.2.10'], key=key)
                self.assertEqual(_text(result), 'Tria.ge is not configured. Set `key` in `settings.py`.')
                self.assertEqual(asked, [])


class SearchTests(unittest.TestCase):
    def test_nothing_found(self):
        result, _ = _run(['query:192.0.2.10'], {'data': [], 'next': None})
        self.assertEqual(_text(result), 'Tria.ge finds no sample for `ip:192.0.2.10`.')

    def test_the_samples_table(self):
        answer = {'data': [_sample(0), _sample(1, kind='url', url='http://www.example.com/invoice', filename=None,
                                               tags=['family:examplestealer'], score=10)], 'next': None}
        result, _ = _run(['query:192.0.2.10'], answer)
        section = result['responses'][0]
        self.assertEqual(section['preamble'], 'Tria.ge finds 2 sample(s) for `ip:192.0.2.10`:')
        self.assertEqual(section['tone'], 'danger')
        self.assertEqual(_fields(section), {'ID': '261200-abcd123456', 'Kind': 'file', 'Target': 'invoice.exe', 'Status': 'reported',
                                            'Submitted': '2026-12-01T09:00:00Z', 'Completed': '2026-12-01T09:05:00Z',
                                            'Tags': '-', 'Score': '-'})
        self.assertEqual(_fields(section, 1)['Score'], '10/10, known bad')
        self.assertEqual(_all(section, 'Target', 1)[0]['stixtype'], 'url')
        self.assertNotIn('uploads', result)

    def test_pages_follow_next_up_to_the_limit(self):
        def answer(path, params):
            page = int(params.get('offset', 0))
            return {'data': [_sample(page * 10 + i) for i in range(10)], 'next': str(page + 1)}
        result, asked = _run(['query:192.0.2.10'], answer, limits={'apilimit': 10, 'limit': 30})
        self.assertEqual([params.get('offset') for _, params in asked], [None, '1', '2'])
        self.assertEqual(result['responses'][0]['preamble'], 'Tria.ge finds 30 or more sample(s) for `ip:192.0.2.10`, the first 10:')
        self.assertEqual(len(json.loads(result['uploads'][0]['bytes'])), 30)
        self.assertTrue(result['uploads'][0]['filename'].startswith('triage-ip-'))

    def test_a_page_without_next_ends_the_search(self):
        result, asked = _run(['query:192.0.2.10'], {'data': [_sample(i) for i in range(12)], 'next': None})
        self.assertEqual(len(asked), 1)
        self.assertEqual(result['responses'][0]['preamble'], 'Tria.ge finds 12 sample(s) for `ip:192.0.2.10`, the first 10:')
        self.assertIn('_The JSON file has every sample read._', _text(result))

    def test_the_same_next_twice_ends_the_search(self):
        _, asked = _run(['query:192.0.2.10'], lambda path, params: {'data': [_sample(1)], 'next': 'same'})
        self.assertEqual(len(asked), 2)

    def test_a_refused_later_page_keeps_the_pages_read(self):
        def answer(path, params):
            return {'error': 'RATE_LIMITED', 'message': 'slow down'} if params.get('offset') else {'data': [_sample(1)], 'next': '1'}
        result, asked = _run(['query:192.0.2.10'], answer, status=lambda path: 200)
        self.assertEqual(len(asked), 2)
        text = _text(result)
        self.assertIn('Tria.ge finds 1 or more sample(s)', text)
        self.assertIn('_Page 2 was not read: Tria.ge did not answer the search: `slow down`_', text)

    def test_a_refused_search_is_said_once(self):
        result, asked = _run(['query:192.0.2.10'], {'error': 'UNAUTHORIZED', 'message': 'invalid token'}, status=401)
        self.assertEqual(_text(result), 'Tria.ge did not answer the search (HTTP 401): `invalid token`')
        self.assertEqual(len(asked), 1)

    def test_an_error_without_an_error_kind_is_asked_once(self):
        result, asked = _run(['query:192.0.2.10'], {'message': 'bad gateway'}, status=502)
        self.assertEqual(_text(result), 'Tria.ge did not answer the search (HTTP 502): `bad gateway`')
        self.assertEqual(len(asked), 1)
        result, asked = _run(['query:192.0.2.10'], b'<html>', status=503)
        self.assertEqual(_text(result), 'Tria.ge did not answer the search (HTTP 503).')
        self.assertEqual(len(asked), 1)

    def test_an_answer_that_is_no_object(self):
        result, _ = _run(['query:192.0.2.10'], [_sample()])
        self.assertEqual(_text(result), 'Tria.ge answered the search with something that is not a JSON object (HTTP 200).')


class SampleTests(unittest.TestCase):
    def test_the_sample_record(self):
        result, _ = _run([f'query:{SAMPLE_ID}'], _overview)
        first = result['responses'][0]
        self.assertEqual(first['preamble'], f'Tria.ge sample `{SAMPLE_ID}`:')
        self.assertEqual(first['tone'], 'danger')
        fields = _fields(first)
        self.assertEqual(fields['Target'], 'invoice.exe')
        self.assertEqual(fields['Score'], '10/10, known bad')
        self.assertEqual(fields['Family'], 'examplestealer')
        self.assertEqual(fields['Tags'], 'family:examplestealer, stealer')
        self.assertEqual(fields['ATT&CK'], 'T1082, T1555, T1555.003')
        self.assertEqual(fields['Size'], '102,400 bytes')
        self.assertEqual(fields['MD5'], MD5)
        self.assertEqual(_all(first, 'SHA256')[0]['stixtype'], 'file:hashes.SHA-256')
        self.assertNotIn('SHA1', fields)

    def test_scores_and_their_colours(self):
        for score, text, tone in ((1, '1/10, no (potentially) malicious behaviour was detected', None), (5, '5/10, likely benign', None),
                                  (6, '6/10, shows suspicious behaviour', 'warning'), (7, '7/10, shows suspicious behaviour', 'warning'),
                                  (8, '8/10, likely malicious', 'danger'), (9, '9/10, likely malicious', 'danger'),
                                  (10, '10/10, known bad', 'danger')):
            with self.subTest(score=score):
                overview = dict(OVERVIEW, analysis=dict(OVERVIEW['analysis'], score=score))
                result, _ = _run([f'query:{SAMPLE_ID}'], lambda path, params: b'MZ' if path.endswith('/sample') else overview)
                self.assertEqual(_fields(result['responses'][0])['Score'], text)
                self.assertEqual(result['responses'][0]['tone'], tone)

    def test_the_configuration_each_network_value_typed(self):
        result, _ = _run([f'query:{SAMPLE_ID}'], _overview)
        config = _section(result, 'Configuration')
        self.assertEqual(config['tone'], 'danger')
        self.assertEqual(_fields(config)['Family'], 'examplestealer')
        self.assertEqual(_fields(config)['Botnet'], 'demo')
        self.assertEqual([(f['value'], f.get('stixtype')) for f in _all(config, 'C2')],
                         [('https://c2.example.net/gate.php', 'url'), ('192.0.2.10:443', 'ipv4-addr'),
                          ('[2001:db8::1]:8443', 'ipv6-addr'), ('c2.example.org:80', 'domain-name')])
        self.assertEqual(_fields(config)['Wallet'], '0x0000000000000000000000000000000000000000')
        dropper = _section(result, 'Dropper')
        self.assertEqual(_all(dropper, 'URL')[0]['value'], 'http://cdn.example.org/a.bin')

    def test_the_network_indicators_of_the_sample_and_its_targets_each_once(self):
        network = _section(_run([f'query:{SAMPLE_ID}'], _overview)[0], 'Network indicators')
        self.assertEqual([(f['name'], f['value'], f['stixtype']) for f in network['records'][0]['fields']],
                         [('Domain', 'c2.example.net', 'domain-name'), ('Domain', 'cdn.example.org', 'domain-name'),
                          ('IP', '192.0.2.10', 'ipv4-addr'), ('URL', 'http://c2.example.net/gate.php', 'url')])

    def test_signatures_worst_first(self):
        signatures = _section(_run([f'query:{SAMPLE_ID}'], _overview)[0], 'Signatures')
        self.assertEqual(signatures['paragraph'], 'Signatures (3 of 3, worst first)')
        self.assertEqual([_fields(signatures, row)['Signature'] for row in range(3)],
                         ['Examplestealer', 'Credentials from password stores', 'Reads system information'])
        self.assertEqual(_fields(signatures, 0)['ATT&CK'], '-')
        self.assertEqual(_fields(signatures, 1)['ATT&CK'], 'T1555, T1555.003')

    def test_the_report_and_the_sample_file_are_attached(self):
        result, _ = _run([f'query:{SAMPLE_ID}'], _overview)
        report, sample = result['uploads']
        self.assertTrue(report['filename'].startswith('triage-sample-'))
        self.assertEqual(json.loads(report['bytes']), OVERVIEW)
        self.assertEqual(sample, {'filename': f'triage-sample-{SAMPLE_ID}.bin', 'bytes': b'MZ sample bytes'})
        self.assertIn('**Tria.ge Malware Sample (DANGEROUS):** the `.bin` file is the sample itself.', _text(result))

    def test_without_the_sample_file_only_the_report(self):
        result, _ = _run([f'query:{SAMPLE_ID}'], _overview, status=lambda path: 403 if path.endswith('/sample') else 200)
        self.assertEqual(len(result['uploads']), 1)
        self.assertNotIn('DANGEROUS', _text(result))

    def test_an_unknown_sample(self):
        result, asked = _run([f'query:{SAMPLE_ID}'], {'error': 'NOT_FOUND', 'message': 'not found'}, status=404)
        self.assertEqual(_text(result), f'Tria.ge does not know the sample `{SAMPLE_ID}`.')
        self.assertEqual(len(asked), 1)

    def test_an_error_is_logged_and_said(self):
        logged = []
        result, _ = _run([f'query:{SAMPLE_ID}'], ConnectionError('down'), logged=logged)
        self.assertEqual(_text(result), 'The Tria.ge lookup failed; see the bot log for details.')
        self.assertEqual(logged, ['triage module error'])


if __name__ == '__main__':
    unittest.main()
