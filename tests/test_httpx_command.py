"""The httpx module: ProjectDiscovery's httpx, run with a fake in its place.

The records here follow httpx's Result type and tlsx's Response type
(runner/types.go in projectdiscovery/httpx, pkg/tlsx/clients/clients.go in
projectdiscovery/tlsx), with values reserved for documentation. None of them
was printed by httpx itself.
"""

import importlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

RECORD = {'timestamp': '2026-12-17T07:00:00Z', 'url': 'https://www.example.com', 'input': 'www.example.com',
          'final_url': 'https://www.example.com/en/', 'title': 'Example Domain', 'scheme': 'https',
          'webserver': 'nginx/1.26.0', 'content_type': 'text/html', 'method': 'GET', 'host': 'www.example.com',
          'host_ip': '192.0.2.50', 'port': '443', 'path': '/', 'time': '118.4ms', 'a': ['192.0.2.50'],
          'tech': ['Nginx:1.26.0', 'HSTS'], 'words': 120, 'lines': 40, 'status_code': 200, 'content_length': 1256,
          'chain_status_codes': [301, 200], 'failed': False, 'cdn': True, 'cdn_name': 'examplecdn', 'cdn_type': 'cdn',
          'tls': {'host': 'www.example.com', 'ip': '192.0.2.50', 'port': '443', 'probe_status': True,
                  'tls_version': 'tls13', 'cipher': 'TLS_AES_128_GCM_SHA256', 'not_before': '2026-10-01T00:00:00Z',
                  'not_after': '2027-01-01T00:00:00Z', 'subject_dn': 'CN=www.example.com', 'subject_cn': 'www.example.com',
                  'subject_an': ['www.example.com', 'example.com'], 'issuer_dn': 'CN=Example CA, O=Example Trust',
                  'issuer_cn': 'Example CA', 'issuer_org': ['Example Trust'], 'expired': False, 'self_signed': False,
                  'mismatched': False}}


def _run(params, stdout=None, returncode=0, stderr='', raises=None, on_path='/usr/local/bin/httpx', version='Current Version: v1.6.0'):
    """Returns (the result, its text, the command lines httpx was run with)."""
    if stdout is None:
        stdout = json.dumps(RECORD) + '\n'
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.httpx.command')
        command.settings.HTTPX_BIN = ''
        runs = []

        def run(argv, *args, **kwargs):
            runs.append(list(argv))
            if '-version' in argv:
                return subprocess.CompletedProcess(argv, 0, '', version)
            if raises:
                raise raises
            return subprocess.CompletedProcess(argv, returncode, stdout, stderr)

        with mock.patch.object(command.subprocess, 'run', run), \
                mock.patch.object(command.shutil, 'which', lambda name, *a, **k: on_path):
            result = command.process('@httpx', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), runs


def _fields(result):
    return [(field['name'], field['value'], field.get('stixtype')) for field in result['responses'][0]['records'][0]['fields']]


class ProbeTests(unittest.TestCase):
    def test_the_command_line(self):
        _, _, runs = _run(['hxxps://www.example[.]com'])
        self.assertEqual(runs[0], ['/usr/local/bin/httpx', '-version'])
        self.assertEqual(runs[1], ['/usr/local/bin/httpx', '-u', 'https://www.example.com', '-json', '-no-color', '-silent',
                                   '-tech-detect', '-title', '-status-code', '-content-length', '-content-type', '-server',
                                   '-tls-grab', '-timeout', '15', '-follow-redirects', '-max-redirects', '5'])

    def test_a_record(self):
        result, _, _ = _run(['www.example.com'])
        self.assertEqual(result['responses'][0]['preamble'], 'httpx probe of `www.example.com`:')
        self.assertEqual(_fields(result), [
            ('URL', 'https://www.example.com', 'url'), ('Final URL', 'https://www.example.com/en/', 'url'),
            ('Status', '301 → 200', None), ('Title', 'Example Domain', None), ('Server', 'nginx/1.26.0', None),
            ('Content-Type', 'text/html', None), ('Content-Length', '1256', None), ('Technologies', 'Nginx:1.26.0, HSTS', None),
            ('IP Address', '192.0.2.50', 'ipv4-addr'), ('CDN', 'examplecdn (cdn)', None),
            ('TLS Subject', 'www.example.com', 'domain-name'), ('TLS Other Names', 'example.com', None),
            ('TLS Issuer', 'Example Trust', None), ('TLS Version', 'tls13', None),
            ('TLS Valid Until', '2027-01-01T00:00:00Z', None), ('Response Time', '118.4ms', None)])
        self.assertTrue(result['uploads'][0]['filename'].startswith('httpx-'))
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), RECORD)

    def test_the_address_from_an_older_httpx(self):
        # httpx before host_ip put the address it connected to in `host`.
        record = dict(RECORD, host='2001:db8::50')
        del record['host_ip']
        self.assertIn(('IP Address', '2001:db8::50', 'ipv6-addr'), _fields(_run(['www.example.com'], stdout=json.dumps(record))[0]))
        record['host'] = 'www.example.com'
        self.assertNotIn('IP Address', [name for name, _, _ in _fields(_run(['www.example.com'], stdout=json.dumps(record))[0])])

    def test_a_bad_certificate_and_no_redirect(self):
        tls = dict(RECORD['tls'], subject_cn='*.example.net', subject_an=['*.example.net', 'example.net'], issuer_org=None,
                   expired=True, self_signed=True, mismatched=True, untrusted='yes')
        record = dict(RECORD, tls=tls, chain_status_codes=None, final_url=RECORD['url'])
        values = {name: (value, stixtype) for name, value, stixtype in _fields(_run(['www.example.com'], stdout=json.dumps(record))[0])}
        self.assertEqual(values['TLS Subject'], ('*.example.net', None))
        self.assertEqual(values['TLS Other Names'], ('example.net', None))
        self.assertEqual(values['TLS Issuer'], ('Example CA', None))
        self.assertEqual(values['TLS Problems'], ('expired, self-signed, name mismatch', None))
        self.assertEqual(values['Status'], ('200', None))
        self.assertNotIn('Final URL', values)

    def test_lines_that_are_not_a_record_are_skipped(self):
        stdout = 'not json\n[1]\n' + json.dumps(dict(RECORD, title='first')) + '\n' + json.dumps(dict(RECORD, title='second')) + '\n'
        self.assertIn(('Title', 'first', None), _fields(_run(['www.example.com'], stdout=stdout)[0]))


class FailureTests(unittest.TestCase):
    def test_bad_input_runs_nothing(self):
        for params, expected in (([], 'Usage: `@httpx <URL|host[:port]>`.'),
                                 (['-config=/etc/x'], 'httpx: `-config=/etc/x` is not a URL or host name.'),
                                 (['x`y|z'], 'httpx: `x y z` is not a URL or host name.')):
            with self.subTest(params=params):
                _, text, runs = _run(params)
                self.assertEqual((text, runs), (expected, []))

    def test_no_httpx(self):
        _, text, runs = _run(['example.com'], on_path=None)
        self.assertTrue(text.startswith("httpx: ProjectDiscovery's httpx is not installed."), text)
        self.assertEqual(runs, [])
        _, text, runs = _run(['example.com'], version='usage: httpx [OPTIONS] URL')
        self.assertTrue(text.startswith("httpx: the `httpx` on the bot's PATH is not ProjectDiscovery's httpx"), text)
        self.assertEqual(runs, [['/usr/local/bin/httpx', '-version']])

    def test_what_goes_wrong_while_probing(self):
        for kwargs, expected in (
                ({'raises': subprocess.TimeoutExpired('httpx', 30)}, 'httpx: no answer from `example.com` within 30 seconds.'),
                ({'raises': OSError('exec format error')}, 'httpx failed to start; see the bot log for details.'),
                ({'stdout': '', 'returncode': 1, 'stderr': '[FTL] secret-looking text'}, 'httpx exited with code 1; see the bot log for details.'),
                ({'stdout': ''}, 'httpx got no answer from `example.com`: it may be down or filtered.'),
                ({'stdout': json.dumps({'url': 'https://example.com', 'failed': True, 'error': 'no address found for host'})},
                 'httpx got no answer from `example.com`: it may be down or filtered.'),
                ({'stdout': json.dumps({'input': 'example.com'})}, 'httpx got no answer from `example.com`: it may be down or filtered.')):
            with self.subTest(expected=expected, kwargs=sorted(kwargs)):
                result, text, _ = _run(['example.com'], **kwargs)
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)


if __name__ == '__main__':
    unittest.main()
