"""virustotal returns one structured record per lookup, plus ATT&CK and YARA for a file."""

import copy
import importlib
import json
import logging
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

from matterbot_structured import to_legacy  # noqa: E402

API = 'https://www.virustotal.com/api/v3/'
MALPEDIA = 'https://malpedia.caad.fkie.fraunhofer.de/api/get/yara/'
FIXTURES = REPO_ROOT / 'tests' / 'fixtures'
EICAR = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
# Recorded from the live API on 2026-12-12 with a key that is not in the files.
FILE = json.loads((FIXTURES / 'commands' / 'virustotal.json').read_text())['answer']
IP = json.loads((FIXTURES / 'virustotal' / 'ip.json').read_text())['answer']
DOMAIN = json.loads((FIXTURES / 'virustotal' / 'domain.json').read_text())['answer']
# The shapes below follow the fields the module reads. They are not recordings.
URL = {'data': {'type': 'url', 'attributes': {
    'last_final_url': 'https://example.com/landing',
    'last_http_response_code': 200,
    'last_http_response_headers': {'Content-Type': 'text/html', 'Content-Length': '1256', 'Server': 'nginx'},
    'last_analysis_stats': {'malicious': 3, 'suspicious': 1, 'undetected': 6, 'harmless': 10},
    'threat_names': ['Mal/HTMLGen-A'],
    'tags': ['phishing', 'base64-embedded'],
}}}
MITRE = {'data': {'Zenbox': {'tactics': [
    {'id': 'TA0002', 'name': 'Execution', 'link': 'https://evil.example/ta',
     'techniques': [
         {'id': 'T1059', 'name': 'Command and Scripting Interpreter', 'link': 'https://evil.example/t'},
         {'id': 'T1059.001', 'name': 'PowerShell', 'link': 'https://evil.example/s'}]},
    {'id': 'TA0005', 'name': 'Defense Evasion', 'link': 'https://evil.example/ta',
     'techniques': [
         {'id': 'T1059', 'name': 'Command and Scripting Interpreter', 'link': 'https://evil.example/t'},
         {'id': '[x](https://evil.example/id)', 'name': 'Not an ATT&CK id', 'link': 'https://evil.example/u'}]},
]}}}
NO_MITRE = {'data': {}}
NOT_FOUND = {'error': {'code': 'NotFoundError', 'message': 'not found'}}


class FakeResponse(object):
    def __init__(self, payload, status_code=200, content=b''):
        self.payload = payload
        self.status_code = status_code
        self.content = content

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _process(params, answers=None, key=None, malpedia=True):
    """Run process(). `answers` maps the end of a request URL to a FakeResponse.

    Returns (what the bot is handed, the requests sent as (url, headers)).
    """
    sent = []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')

    def get(url, headers=None, timeout=None, allow_redirects=True):
        sent.append((url, dict(headers or {})))
        for ending in sorted(answers or {}, key=len, reverse=True):
            if url.endswith(ending):
                answer = answers[ending]
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return FakeResponse(NOT_FOUND, 404)
    fake.get = get
    sys.modules['requests'] = fake
    sys.modules.pop('commands.virustotal.command', None)
    quiet = logging.root.manager.disable
    logging.disable(logging.CRITICAL)   # the failures below are provoked
    try:
        command = importlib.import_module('commands.virustotal.command')
        command.settings.APIURL = copy.deepcopy(command.settings.APIURL)
        command.settings.APIURL['malpedia']['enabled'] = malpedia
        if key is not None:
            command.settings.APIURL['virustotal']['key'] = key
        return to_legacy(command.process('@virustotal', 'soc', 'alice', params, [], None)), sent
    finally:
        logging.disable(quiet)
        sys.modules.pop('commands.virustotal.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


def _text(result):
    return '\n'.join(message['text'] for message in result['messages'])


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **')]


def _file_answers(**extra):
    answers = {f'files/{EICAR}': FakeResponse(FILE),
               '/behaviour_mitre_trees': FakeResponse(NO_MITRE)}
    answers.update(extra)
    return answers


class RecordedAnswerTests(unittest.TestCase):
    def test_a_file_shows_its_names_type_and_share_of_engines(self):
        result, sent = _process([EICAR], _file_answers())
        text = _text(result)
        self.assertIn(f'**VirusTotal**\n\nSearch for `{EICAR}`:', text)
        self.assertEqual(_rows(text), [
            '| ***File*** |  |',
            '| **Name(s)** | `virus.eicar/test, eicar, test, file` |',
            '| **Type** | `EICAR virus test files` |',
            '| **TrID** | `file seems to be plain text/ASCII (0.0%)` |',
            '| ***Verdict*** |  |',
            '| **Maliciousness** | `certain (89.04%)` |',
            f'| **Report** | [VirusTotal detailed report](https://www.virustotal.com/gui/file/{EICAR}) |',
        ])
        self.assertEqual([url for url, _ in sent],
                         [f'{API}files/{EICAR}', f'{API}files/{EICAR}/behaviour_mitre_trees'])

    def test_the_file_names_others_uploaded_it_under_are_not_shown(self):
        text = _text(_process([EICAR], _file_answers())[0])
        self.assertNotIn('Income_Tax_Refund_Form_2026', text)

    def test_an_address_shows_its_certificate(self):
        result, sent = _process(['8.8.8.8'], {'ip_addresses/8.8.8.8': FakeResponse(IP)})
        rows = _rows(_text(result))
        self.assertEqual(rows[0], '| ***Certificate*** |  |')
        self.assertTrue(rows[1].startswith('| **Domain Name(s)** | `*.dns.google.com, 2001:4860:4860::64, '))
        self.assertEqual(rows[2:], [
            '| **Key** | `RSA-2048` |',
            '| **Signature** | `sha256RSA` |',
            '| **Issuer** | `Google Trust Services, WR2, US` |',
            '| ***Verdict*** |  |',
            '| **Maliciousness** | `safe (0.0%)` |',
            '| **Report** | [VirusTotal detailed report](https://www.virustotal.com/gui/ip-address/8.8.8.8) |',
        ])
        self.assertEqual(len(sent), 1)

    def test_a_domain_shows_dns_records_and_certificate_in_a_fixed_order(self):
        result, _ = _process(['example.com'], {'domains/example.com': FakeResponse(DOMAIN)})
        self.assertEqual(_rows(_text(result)), [
            '| ***DNS*** |  |',
            '| **A** | `104.20.23.154, 172.66.147.243` |',
            '| **NS** | `elliott.ns.cloudflare.com, hera.ns.cloudflare.com` |',
            '| **TXT** | `_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9, v=spf1 -all` |',
            '| ***Certificate*** |  |',
            '| **Domain Name(s)** | `*.example.com, example.com` |',
            '| **Key** | `EC-secp256r1` |',
            '| **Signature** | `1.2.840.10045.4.3.2` |',
            '| **Issuer** | `SSL Corporation, Cloudflare TLS Issuing ECC CA 3, US` |',
            '| ***Verdict*** |  |',
            '| **Maliciousness** | `safe (0.0%)` |',
            '| **Report** | [VirusTotal detailed report](https://www.virustotal.com/gui/domain/example.com) |',
        ])

    def test_the_same_answer_renders_the_same_twice(self):
        answers = {'domains/example.com': FakeResponse(DOMAIN)}
        self.assertEqual(_text(_process(['example.com'], answers)[0]),
                         _text(_process(['example.com'], answers)[0]))


class UrlTests(unittest.TestCase):
    ID = 'aHR0cHM6Ly9leGFtcGxlLmNvbS9h'   # urlsafe base64 of the URL, without padding

    def test_a_url_is_looked_up_by_its_id_and_the_final_url_is_defanged(self):
        result, sent = _process(['hxxps://example[.]com/a'], {f'urls/{self.ID}': FakeResponse(URL)})
        self.assertEqual([url for url, _ in sent], [f'{API}urls/{self.ID}'])
        self.assertEqual(_rows(_text(result)), [
            '| ***Response*** |  |',
            '| **Final URL** | `hxxps://example[.]com/landing` |',
            '| **Status** | `200` |',
            '| **Content** | `text/html (1256 bytes)` |',
            '| **Server** | `nginx` |',
            '| ***Verdict*** |  |',
            '| **Maliciousness** | `possibly (20.0%)` |',
            '| **Threat(s)** | `Mal/HTMLGen-A` |',
            '| **Tags** | `base64-embedded, phishing` |',
            f'| **Report** | [VirusTotal detailed report](https://www.virustotal.com/gui/url/{self.ID}) |',
        ])

    def test_header_names_are_found_in_any_case(self):
        # Header names do not depend on case, and over HTTP/2 they arrive in lower case.
        answer = copy.deepcopy(URL)
        answer['data']['attributes']['last_http_response_headers'] = {
            'content-type': 'text/html', 'CONTENT-LENGTH': '1256', 'server': 'nginx'}
        result, _ = _process(['hxxps://example[.]com/a'], {f'urls/{self.ID}': FakeResponse(answer)})
        rows = _rows(_text(result))
        self.assertIn('| **Content** | `text/html (1256 bytes)` |', rows)
        self.assertIn('| **Server** | `nginx` |', rows)


class MitreTests(unittest.TestCase):
    def test_tactics_and_techniques_are_listed_once_with_links_built_from_the_id(self):
        text = _text(_process([EICAR], _file_answers(**{'/behaviour_mitre_trees': FakeResponse(MITRE)}))[0])
        self.assertIn('#### MITRE ATT&CK (Zenbox sandbox)', text)
        self.assertEqual(text.count('[T1059](https://attack.mitre.org/techniques/T1059/)'), 1)
        self.assertIn('| `TTP` | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | `PowerShell` |', text)
        self.assertIn('| `Tactic` | [TA0002](https://attack.mitre.org/tactics/TA0002/) | `Execution` |', text)
        self.assertIn('TTP MITRE IDs for easy pivoting: `T1059 T1059.001`', text)
        self.assertIn('Tactic MITRE IDs for easy pivoting: `TA0002 TA0005`', text)

    def test_the_link_in_the_answer_is_never_posted(self):
        text = _text(_process([EICAR], _file_answers(**{'/behaviour_mitre_trees': FakeResponse(MITRE)}))[0])
        outside = ''.join(part for index, part in enumerate(text.split('`')) if index % 2 == 0)
        self.assertNotIn('evil.example', outside)
        self.assertIn('| `TTP` | `[x](https://evil.example/id)` | `Not an ATT&CK id` |', text)

    def test_an_id_with_a_line_break_is_no_attack_id(self):
        # `$` matches before a final line break: the ids are matched whole, so none ends a pivoting line early.
        answer = copy.deepcopy(MITRE)
        tactic = answer['data']['Zenbox']['tactics'][0]
        tactic['id'] = 'TA0002\n'
        tactic['techniques'][0]['id'] = 'T1059\n'
        text = _text(_process([EICAR], _file_answers(**{'/behaviour_mitre_trees': FakeResponse(answer)}))[0])
        self.assertIn('TTP MITRE IDs for easy pivoting: `T1059 T1059.001`', text)
        self.assertIn('Tactic MITRE IDs for easy pivoting: `TA0005`', text)
        self.assertNotIn('](https://attack.mitre.org/tactics/TA0002', text)

    def test_a_failing_attack_lookup_does_not_cost_the_file_answer(self):
        for failure in (RuntimeError('boom'), FakeResponse(ValueError('not json')), FakeResponse({}, 500)):
            with self.subTest(failure=failure):
                text = _text(_process([EICAR], _file_answers(**{'/behaviour_mitre_trees': failure}))[0])
                self.assertIn('| **Maliciousness** | `certain (89.04%)` |', text)
                self.assertNotIn('MITRE', text)


class MalpediaTests(unittest.TestCase):
    def _file(self, *rulesets):
        answer = copy.deepcopy(FILE)
        answer['data']['attributes']['crowdsourced_yara_results'].extend(
            {'ruleset_name': name, 'source': 'https://malpedia.caad.fkie.fraunhofer.de/'} for name in rulesets)
        return FakeResponse(answer)

    def test_a_matching_malpedia_ruleset_is_attached(self):
        result, sent = _process([EICAR], _file_answers(**{
            f'files/{EICAR}': self._file('win.example_auto', 'win.example_auto'),
            'win.example/zip': FakeResponse(None, content=b'PK-zip')}))
        self.assertEqual(result['messages'][0]['uploads'], [{'filename': 'win.example.zip', 'bytes': b'PK-zip'}])
        self.assertIn('Malpedia YARA ruleset(s) attached: `win.example.zip`', _text(result))
        malpedia = [(url, headers) for url, headers in sent if url.startswith(MALPEDIA)]
        self.assertEqual([url for url, _ in malpedia], [f'{MALPEDIA}win.example/zip'])
        self.assertNotIn('x-apikey', malpedia[0][1])

    def test_the_recorded_file_has_no_malpedia_match_so_nothing_is_fetched(self):
        result, sent = _process([EICAR], _file_answers())
        self.assertNotIn('uploads', result['messages'][0])
        self.assertFalse([url for url, _ in sent if 'malpedia' in url])

    def test_a_ruleset_name_that_is_not_a_plain_name_is_not_requested(self):
        result, sent = _process([EICAR], _file_answers(**{f'files/{EICAR}': self._file('../../x', 'a b', '', 'win.example\n')}))
        self.assertFalse([url for url, _ in sent if 'malpedia' in url])
        self.assertNotIn('uploads', result['messages'][0])

    def test_nothing_is_fetched_when_malpedia_is_switched_off(self):
        _, sent = _process([EICAR], _file_answers(**{f'files/{EICAR}': self._file('win.example')}), malpedia=False)
        self.assertFalse([url for url, _ in sent if 'malpedia' in url])


class ReplyTests(unittest.TestCase):
    def test_an_indicator_virustotal_has_never_seen_posts_nothing(self):
        result, _ = _process(['example.com'])
        self.assertEqual(result, {'messages': []})

    def test_an_answer_without_data_is_a_failed_lookup(self):
        for answer in (FakeResponse({}, 429), FakeResponse({}), FakeResponse([]), FakeResponse(ValueError('x')),
                       FakeResponse({'data': {'attributes': 'x'}})):
            with self.subTest(answer=answer.payload):
                text = _text(_process(['8.8.8.8'], {'ip_addresses/8.8.8.8': answer})[0])
                self.assertEqual(text, 'Failed VirusTotal lookup for `8.8.8.8`, check the API key or try again later ...')

    def test_a_raised_request_gets_the_generic_reply(self):
        text = _text(_process(['8.8.8.8'], {'ip_addresses/8.8.8.8': RuntimeError('secret detail')})[0])
        self.assertEqual(text, 'The VirusTotal lookup failed; see the bot log for details.')

    def test_anything_else_gets_the_usage_line_and_no_request(self):
        for params in ([], ['hello there'], ['2001:4860:4860::8888'], ['CVE-2021-44228']):
            with self.subTest(params=params):
                result, sent = _process(params)
                self.assertEqual(_text(result), 'You must specify an IPv4 address, domain, URL or file hash!')
                self.assertEqual(sent, [])

    def test_the_key_goes_in_the_header_whether_one_or_several_are_configured(self):
        for key, expected in (('one-key', {'one-key'}), (['a-key', 'b-key'], {'a-key', 'b-key'})):
            with self.subTest(key=key):
                _, sent = _process(['8.8.8.8'], {'ip_addresses/8.8.8.8': FakeResponse(IP)}, key=key)
                self.assertIn(sent[0][1]['x-apikey'], expected)
                self.assertNotIn('key', sent[0][0])

    def test_sparse_attributes_still_give_a_record(self):
        sparse = {'data': {'type': 'ip_address', 'attributes': {
            'last_https_certificate': {'subject': {}, 'public_key': {}},
            'last_analysis_stats': {'malicious': 0, 'harmless': 0}}}}
        text = _text(_process(['8.8.8.8'], {'ip_addresses/8.8.8.8': FakeResponse(sparse)})[0])
        self.assertEqual(_rows(text)[:4], ['| ***Certificate*** |  |', '| **Key** | `N/A-N/A` |',
                                           '| **Signature** | `N/A` |', '| **Issuer** | `N/A` |'])
        self.assertNotIn('Maliciousness', text)


if __name__ == '__main__':
    unittest.main()
