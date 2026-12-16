"""urlhaus shows a URL as a card and a payload hash as a table of the URLs that served it, and answers every failed lookup."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

MD5 = 'd41d8cd98f00b204e9800998ecf8427e'
SHA1 = 'da39a3ee5e6b4b0d3255bfef95601890afd80709'
SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'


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


def _run(module, params, status=200, answer=None, key='k3y'):
    """(the result, its text, the requests: (url, form data, headers))."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module(f'commands.{module}.command')
        command.settings.APIURL[module]['key'] = key
        asked = []

        def post(url, **kwargs):
            asked.append((url, kwargs.get('data'), kwargs.get('headers')))
            return _Answer(status, answer)

        command.requests.post = post
        result = command.process(f'@{module}', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| `') or line.startswith('| **')]


def _url(n, **fields):
    url = {'url_id': str(n), 'url': f'https://example.com/{n}.exe', 'url_status': 'offline', 'filename': f'{n}.exe',
           'firstseen': '2025-12-01 10:00:00 UTC', 'urlhaus_reference': f'https://urlhaus.abuse.ch/url/{n}/'}
    url.update(fields)
    return url


URL_ANSWER = {'query_status': 'ok', 'id': '7', 'urlhaus_reference': 'https://urlhaus.abuse.ch/url/7/', 'url': 'https://example.com/a',
              'url_status': 'online', 'host': 'example.com', 'date_added': '2025-12-01 10:00:00 UTC', 'threat': 'malware_download',
              'tags': ['exe', 'Mozi', 'exe'], 'payloads': [{'filename': 'a.exe'}, {'filename': 'a.exe'}, {'filename': 'b.exe'}]}


class UrlTests(unittest.TestCase):
    def test_a_url(self):
        result, text, asked = _run('urlhaus', ['hxxps://example[.]com/a'], answer=URL_ANSWER)
        self.assertEqual(asked, [('https://urlhaus-api.abuse.ch/v1/url/', {'url': 'https://example.com/a'}, {'Auth-Key': 'k3y'})])
        self.assertIn('URLhaus search for `https://example.com/a`:', text)
        self.assertEqual(_rows(text), [
            '| **Threat** | `malware_download` |', '| **Status** | `online` |', '| **Host** | `example.com` |',
            '| **Date Added** | `2025-12-01 10:00:00 UTC` |', '| **Tags** | `exe, Mozi` |', '| **Payloads** | `a.exe, b.exe` |',
            '| **Reference** | [URLhaus ID 7](https://urlhaus.abuse.ch/url/7/) |'])
        self.assertEqual(result['responses'][0]['tone'], 'danger')

    def test_an_offline_url_is_a_warning(self):
        result = _run('urlhaus', ['https://example.com/a'], answer=dict(URL_ANSWER, url_status='offline'))[0]
        self.assertEqual(result['responses'][0]['tone'], 'warning')

    def test_the_url_is_echoed_in_its_code_span(self):
        # On main, a backtick in the URL ended the code span, and the mention after it was live.
        text = _run('urlhaus', ['https://example.com/a`b@all'], answer=URL_ANSWER)[1]
        self.assertIn('URLhaus search for `https://example.com/ab@all`:', text)

    def test_the_reference_is_a_link_only_for_its_own_address(self):
        text = _run('urlhaus', ['https://example.com/a'], answer=dict(URL_ANSWER, urlhaus_reference='https://evil.example/x)'))[1]
        self.assertIn('| **Reference** | `URLhaus ID 7` |', text)


class HashTests(unittest.TestCase):
    def test_each_url_is_a_row(self):
        # On main, every URL after the first was on the line of the one before it.
        answer = {'query_status': 'ok', 'file_type': 'exe', 'signature': 'Mozi', 'urls': [_url(1), _url(2, url_status='online')]}
        result, text, asked = _run('urlhaus', [SHA256.upper()], answer=answer)
        self.assertEqual(asked[0][:2], ('https://urlhaus-api.abuse.ch/v1/payload/', {'sha256_hash': SHA256.upper()}))
        self.assertIn(f'URLhaus search for `{SHA256.upper()}` (file type `exe`, signature `Mozi`): 2 URL(s) that served it:', text)
        self.assertEqual(_rows(text), [
            '| `https://example.com/1.exe` | `offline` | `1.exe` | `2025-12-01 10:00:00 UTC` | [URLhaus ID 1](https://urlhaus.abuse.ch/url/1/) |',
            '| `https://example.com/2.exe` | `online` | `2.exe` | `2025-12-01 10:00:00 UTC` | [URLhaus ID 2](https://urlhaus.abuse.ch/url/2/) |'])

    def test_a_long_list_stops_at_the_limit(self):
        text = _run('urlhaus', [MD5], answer={'query_status': 'ok', 'urls': [_url(n) for n in range(12)]})[1]
        self.assertIn(f'URLhaus search for `{MD5}`: 12 URL(s) that served it:', text)
        self.assertEqual(len(_rows(text)), 10)
        self.assertIn('_…and 2 more URLs: see URLhaus._', text)

    def test_a_hash_without_urls_gets_a_reply(self):
        # On main, this failed: "The URLhaus lookup failed".
        self.assertEqual(_run('urlhaus', [MD5], answer={'query_status': 'ok', 'urls': []})[1],
                         f'URLhaus knows `{MD5}` but sent no URLs for it.')

    def test_a_sha1_hash_is_not_looked_up(self):
        # The payload lookup takes an MD5 or a SHA256 hash.
        self.assertEqual(_run('urlhaus', [SHA1], answer={'query_status': 'ok'})[0:3:2], ({'messages': []}, []))


class AnswerTests(unittest.TestCase):
    def test_an_ioc_it_does_not_have_gets_no_reply(self):
        for params in ([MD5], ['https://example.com/a']):
            with self.subTest(params=params):
                self.assertEqual(_run('urlhaus', params, answer={'query_status': 'no_results'})[0], {'messages': []})

    def test_every_failed_answer_gets_a_reply(self):
        for status, answer, expected in (
                (401, {}, 'URLhaus refused the key (HTTP 401).'),
                (403, ValueError('x'), 'URLhaus refused the key (HTTP 403).'),
                (429, {}, 'URLhaus: rate-limited (HTTP 429).'),
                (500, {'error': 'x'}, f'URLhaus answered HTTP 500 to the lookup of `{MD5}`, without a query status.'),
                (200, {}, f'URLhaus answered HTTP 200 to the lookup of `{MD5}`, without a query status.'),
                (502, ValueError('x'), f'URLhaus sent no JSON for `{MD5}` (HTTP 502).'),
                (200, {'query_status': 'invalid_md5'}, f'URLhaus answered `invalid_md5` for `{MD5}` (HTTP 200).')):
            with self.subTest(status=status, answer=answer):
                self.assertEqual(_run('urlhaus', [MD5], status, answer)[1], expected)

    def test_the_placeholder_key_is_not_sent(self):
        result, text, asked = _run('urlhaus', ['https://example.com/a'], key='<your-urlhaus-api-key-here>')
        self.assertEqual((text, asked), ('URLhaus is not configured. Set `key` in `settings.py`.', []))


if __name__ == '__main__':
    unittest.main()
