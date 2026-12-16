"""reversinglabs shows its answers as cards, and attaches the A1000 sample as the A1000 sends it."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
SHA1 = 'da39a3ee5e6b4b0d3255bfef95601890afd80709'
MD5 = 'd41d8cd98f00b204e9800998ecf8427e'
A1000 = 'https://a1000.example.com/api/'
TICLOUD = 'https://data.example.com/api/'
# A1000's network answers, as documented: no `suspicious` count.
IP_REPORT = {'requested_ip': '192.0.2.1', 'modified_time': '2026-12-01T00:00:00',
             'top_threats': [{'threat_name': 'Win32.Trojan.X', 'files_count': 3, 'risk_score': 9}],
             'third_party_reputations': {'statistics': {'total': 10, 'malicious': 2, 'clean': 3, 'undetected': 5}}}
SAMPLE = {'count': 1, 'next': None, 'previous': None, 'results': [{
    'sha1': SHA1, 'sha256': SHA256, 'md5': MD5, 'classification': 'malicious', 'riskscore': 10,
    'classification_result': 'Win32.Trojan.X', 'file_type': 'PE', 'file_size': 1024, 'local_first_seen': '2026-01-01T00:00:00Z'}]}
# The A1000 documents its sample download as readable by ZIP tools: these bytes start like a ZIP archive.
ZIPPED = b'PK\x03\x04' + b'made-up archive'
DOWNLOAD = f'samples/{SHA256}/download/'
PRESENCE = {'rl': {'malware_presence': {'status': 'MALICIOUS', 'query_hash': {'sha256': SHA256}, 'reason': 'antivirus',
                                        'threat_name': 'Win32.Trojan.X', 'threat_level': 5, 'trust_factor': 5,
                                        'scanner_count': 40, 'scanner_match': 30, 'scanner_percent': 75.0,
                                        'first_seen': '2026-01-01T00:00:00', 'last_seen': '2026-12-01T00:00:00'}}}


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload
        if isinstance(payload, bytes):
            self.content = payload
        else:
            self.content = json.dumps(payload).encode() if not isinstance(payload, Exception) else b'<html>'

    def iter_content(self, chunk_size=1):
        yield from (self.content[i:i + 4] for i in range(0, len(self.content), 4))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return json.loads(json.dumps(self._payload))


def _run(params, routes=None, a1000=('k3y',), ticloud=('user', 'pass'), **settings):
    """process() with each request answered by the first route whose key is in its URL: (result, text, requests)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.reversinglabs.command')
        command.settings.APIURL['a1000'].update(url=A1000, key=a1000[0] if a1000 else '<your-a1000-key-here>')
        command.settings.APIURL['ticloud'].update(url=TICLOUD, username=ticloud[0] if ticloud else '<your-TICloud-username-here>',
                                                  password=ticloud[1] if ticloud else '<your-TICloud-password-here>')
        for name, value in settings.items():
            setattr(command.settings, name, value)
        asked = []

        def request(method, url, **kwargs):
            asked.append((method, url, kwargs))
            reply = next((reply for part, reply in (routes or {}).items() if part in url), (404, {}))
            if isinstance(reply, BaseException):
                raise reply
            return _Answer(*reply)

        command.requests.request = request
        result = command.process('@rl', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked


class HashTests(unittest.TestCase):
    ROUTES = {'samples/v2/list/details/': (200, SAMPLE), 'malware_presence': (200, PRESENCE), DOWNLOAD: (200, ZIPPED)}

    def test_the_sample_is_attached_as_the_a1000_sends_it(self):
        result, text, asked = _run([SHA256], self.ROUTES)
        # Last, after both lookups, from the A1000 in the settings.
        method, url, kwargs = asked[-1]
        self.assertEqual((method, url), ('GET', A1000 + DOWNLOAD))
        self.assertEqual(kwargs['headers'], {'Authorization': 'Token k3y'})
        self.assertIs(kwargs['allow_redirects'], False)
        self.assertIs(kwargs['stream'], True)
        self.assertEqual([upload['filename'][:len('reversinglabs-') + 64] for upload in result['uploads']],
                         [f'reversinglabs-{SHA256}', f'sample-{SHA256}.zip'])
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), SAMPLE)
        self.assertEqual(result['uploads'][1]['bytes'], ZIPPED)
        a1000_card = text.split('ReversingLabs TitaniumCloud')[0]
        self.assertIn(f'_The A1000 answer is attached as JSON._\n_The sample is attached as `sample-{SHA256}.zip`._', a1000_card)
        self.assertNotIn('sample page', text)

    def test_a_sample_that_is_not_a_zip_is_attached_as_it_is(self):
        result = _run([SHA256], dict(self.ROUTES, **{DOWNLOAD: (200, b'MZ made-up')}))[0]
        self.assertEqual([(u['filename'], u['bytes']) for u in result['uploads'][1:]], [(f'sample-{SHA256}.bin', b'MZ made-up')])

    def test_a_sample_that_cannot_be_downloaded_gets_a_note_and_the_cards_stay(self):
        for reply, why in (((404, {}), 'HTTP 404'), ((503, {'detail': 'disk'}), 'HTTP 503'),
                           (harness._RequestException('GET … refused'), 'the request failed (see the bot log)')):
            with self.subTest(why=why):
                result, text, _ = _run([SHA256], dict(self.ROUTES, **{DOWNLOAD: reply}))
                self.assertEqual(len(result['uploads']), 1)
                self.assertIn(f'The sample `{SHA256}` is not attached: {why}.', text.split('ReversingLabs TitaniumCloud')[0])
                self.assertIn('| **Status** | `MALICIOUS` |', text)
                self.assertNotIn('refused', text)

    def test_a_sample_is_not_downloaded_after_the_time_limit(self):
        result, text, asked = _run([SHA256], self.ROUTES, SAMPLE_SECONDS=0)
        self.assertNotIn(A1000 + DOWNLOAD, [url for _, url, _ in asked])
        self.assertEqual(len(result['uploads']), 1)
        self.assertIn(f'The sample `{SHA256}` is not attached: it was not downloaded within 0 seconds.', text)

    def test_each_sample_is_downloaded_once(self):
        twice = dict(SAMPLE, count=2, results=SAMPLE['results'] * 2)
        result, _, asked = _run([SHA256], dict(self.ROUTES, **{'samples/v2/list/details/': (200, twice)}))
        self.assertEqual([url for _, url, _ in asked].count(A1000 + DOWNLOAD), 1)
        self.assertEqual(len(result['uploads']), 2)

    def test_both_sources_from_their_settings(self):
        _, text, asked = _run([SHA256.upper()], self.ROUTES)
        self.assertEqual([(method, url) for method, url, _ in asked], [
            ('POST', A1000 + 'samples/v2/list/details/'), ('GET', TICLOUD + f'databrowser/malware_presence/query/sha256/{SHA256}'),
            ('GET', A1000 + DOWNLOAD)])
        self.assertEqual(asked[0][2]['json'], {'hash_values': [SHA256], 'skip_reanalysis': True})
        self.assertEqual(asked[0][2]['headers']['Authorization'], 'Token k3y')
        self.assertEqual(asked[1][2]['auth'], ('user', 'pass'))
        self.assertIn('| **Classification** | `malicious (risk 10)` |', text)
        self.assertIn('| **Detection** | `30 of 40 (75.0%)` |', text)
        self.assertIn('| **Threat Level** | `5 of 5` |', text)
        # A trust factor is for a known file.
        self.assertNotIn('Trust Factor', text)

    def test_a_sparse_result_shows_what_it_has(self):
        # On main, a field a result did not have repeated the one before it, or failed the lookup.
        routes = {'samples/v2/list/details/': (200, {'count': 1, 'results': [{'ticloud': {'first_seen': '2026-01-01'}}]})}
        text, asked = _run([MD5], routes, ticloud=None)[1:]
        self.assertIn('| **First Seen** | `2026-01-01` |', text)
        self.assertNotIn('Classification', text)
        # Without a SHA256 in the answer, the sample is asked for by the hash given.
        self.assertEqual(asked[-1][1], A1000 + f'samples/{MD5}/download/')

    def test_one_source_failing_leaves_the_other(self):
        routes = {'samples/v2/list/details/': (403, {'detail': 'no'}), 'malware_presence': (200, PRESENCE)}
        text = _run([SHA256], routes)[1]
        self.assertIn('ReversingLabs TitaniumCloud malware presence for', text)
        self.assertIn('ReversingLabs A1000 refused the credentials (HTTP 403).', text)

    def test_a_hash_neither_source_has_gets_no_reply(self):
        self.assertEqual(_run([SHA256], {'samples/v2/list/details/': (200, {'count': 0, 'results': []})})[0], {'messages': []})

    def test_titaniumcloud_alone(self):
        result, text, asked = _run([SHA1], self.ROUTES, a1000=None)
        self.assertEqual([url for _, url, _ in asked], [TICLOUD + f'databrowser/malware_presence/query/sha1/{SHA1}'])
        self.assertNotIn('uploads', result)


class NetworkTests(unittest.TestCase):
    def test_the_documented_ip_report(self):
        # On main, the missing `suspicious` count failed the lookup after the top threats.
        result, text, asked = _run(['192.0.2.1'], {'network-threat-intel/ip/': (200, IP_REPORT)})
        self.assertEqual([url for _, url, _ in asked], [A1000 + 'network-threat-intel/ip/192.0.2.1/report/'])
        self.assertIn('| **Third-party verdicts** | `2 malicious, 3 clean, 5 undetected of 10` |', text)
        self.assertIn('| **Reference** | [Spectra Analyze report](https://a1000.example.com/ip/192.0.2.1/analysis/ip/) |', text)
        self.assertIn('| `Win32.Trojan.X` | `9` | `3` |', text)
        self.assertEqual(result['responses'][0]['tone'], 'warning')

    def test_an_explicit_type(self):
        # On main, `@rl ip <address>` never set the endpoint: "The ReversingLabs lookup failed".
        _, text, asked = _run(['ip', '192.0.2.1'], {'network-threat-intel/ip/': (200, IP_REPORT)})
        self.assertEqual(len(asked), 1)
        self.assertIn('2 malicious', text)
        self.assertEqual(_run(['ip', 'example.com'])[1], 'ReversingLabs: `example.com` is not an IP address.')

    def test_a_url_is_sent_as_it_is_encoded(self):
        # On main, it was lower-cased and put in the URL as it was: the & and the # ended it.
        url = 'https://example.com/A?b=1&c=2#x'
        _, _, asked = _run([url], {'network-threat-intel/url/': (200, {'classification': 'malicious'})})
        self.assertEqual((asked[0][1], asked[0][2]['params']), (A1000 + 'network-threat-intel/url/', {'url': url}))

    def test_a_domain_and_its_dns_records(self):
        answer = {'last_dns_records': [{'type': 'A', 'value': '192.0.2.7', 'provider': 'RL'}], 'last_dns_records_time': '2026-12-01',
                  'third_party_reputations': {'statistics': {'total': 1, 'malicious': 0, 'clean': 1, 'undetected': 0}}}
        result, text, _ = _run(['example.com'], {'network-threat-intel/domain/example.com/': (200, answer)})
        self.assertIn('| `A` | `192.0.2.7` | `RL` |', text)
        self.assertIn('Resolved `2026-12-01`.', text)
        self.assertNotIn('tone', result['responses'][0])

    def test_every_failed_answer_gets_a_reply(self):
        for status, answer, expected in (
                (401, {}, 'ReversingLabs A1000 refused the credentials (HTTP 401).'),
                (429, {}, 'ReversingLabs A1000: rate-limited (HTTP 429).'),
                (500, ValueError('x'), 'ReversingLabs A1000 answered HTTP 500 to the lookup of `192.0.2.1`.'),
                (200, ValueError('x'), 'ReversingLabs A1000 sent no JSON for `192.0.2.1`.')):
            with self.subTest(status=status):
                self.assertEqual(_run(['192.0.2.1'], {'network-threat-intel': (status, answer)})[1], expected)
        self.assertEqual(_run(['192.0.2.1'], {'network-threat-intel': (404, {})})[0], {'messages': []})


class SetupTests(unittest.TestCase):
    def test_not_configured(self):
        self.assertEqual(_run(['192.0.2.1'], a1000=None)[1:], (
            'ReversingLabs A1000 is not configured. Set `url` and `key` under `a1000` in `settings.py`.', []))
        self.assertEqual(_run([SHA256], a1000=None, ticloud=None)[1:], (
            'ReversingLabs is not configured. Set `key` under `a1000`, or `username` and `password` under `ticloud`, in `settings.py`.', []))

    def test_no_value_and_no_indicator(self):
        self.assertIn('Give `@rl` an IP address', _run([])[1])
        self.assertEqual(_run(['hello'])[0:3:2], ({'messages': []}, []))
        self.assertEqual(_run(['fe80::1%a`b@all'])[0:3:2], ({'messages': []}, []))


if __name__ == '__main__':
    unittest.main()
