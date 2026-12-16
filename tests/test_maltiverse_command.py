"""maltiverse looks a URL up by the checksum of the URL as given, and shows its record as a card."""

import importlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return json.loads(json.dumps(self._payload))


def _run(module, params, status=200, answer=None):
    """(the result, its text, the requests: (url, params, headers))."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module(f'commands.{module}.command')
        command.settings.APIURL[module]['key'] = 'k3y'
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs.get('params'), kwargs.get('headers')))
            return _Answer(status, answer)

        command.requests.get = get
        result = command.process(f'@{module}', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| `') or line.startswith('| **')]

import hashlib  # noqa: E402

RECORD = {'_id': '192.0.2.1', 'classification': 'malicious', 'score': 9.5, 'creation_time': '2025-01-01 00:00:00',
          'country_code': 'NL', 'as_name': 'EXAMPLE-AS', 'tag': ['c2', 'botnet'],
          'blacklist': [{'source': 'Feed A', 'first_seen': '2025-02-01 00:00:00', 'description': 'C2 server'}]}


class LookupTests(unittest.TestCase):
    def test_a_url_is_looked_up_by_the_checksum_of_the_url_as_given(self):
        # On main, the whole URL was lower-cased first: the checksum of another URL, so "no record".
        for typed, url in (('https://example.com/Path/A.exe', 'https://example.com/Path/A.exe'),
                           ('hXXps://example[.]com/Path', 'https://example.com/Path')):
            with self.subTest(typed=typed):
                asked = _run('maltiverse', [typed], 404, {})[2]
                self.assertEqual(asked[0][0], 'https://api.maltiverse.com/url/' + hashlib.sha256(url.encode()).hexdigest())

    def test_an_ipv6_zone_is_not_looked_up(self):
        self.assertEqual(_run('maltiverse', ['fe80::1%a`b@all'], answer=RECORD)[0:3:2], ({'messages': []}, []))

    def test_a_record(self):
        result, text, asked = _run('maltiverse', ['192.0.2.1'], answer=RECORD)
        self.assertEqual(asked[0][0], 'https://api.maltiverse.com/ip/192.0.2.1')
        self.assertEqual(asked[0][2]['Authorization'], 'Bearer k3y')
        self.assertIn('Maltiverse record for `192.0.2.1` (IP):', text)
        self.assertIn('| **Classification** | `malicious` |', text)
        self.assertIn('| **Reference** | [Maltiverse ip page](https://maltiverse.com/ip/192.0.2.1) |', text)
        self.assertIn('| `Feed A` | `2025-02-01 00:00:00` | `C2 server` |', text)
        self.assertEqual(result['responses'][0]['tone'], 'danger')

    def test_the_tone_follows_the_classification(self):
        for classification, tone in (('suspicious', 'warning'), ('neutral', None), ('whitelist', None)):
            with self.subTest(classification=classification):
                result = _run('maltiverse', ['192.0.2.1'], answer=dict(RECORD, classification=classification))[0]
                self.assertEqual(result['responses'][0].get('tone'), tone)

    def test_an_answer_that_is_no_record(self):
        self.assertEqual(_run('maltiverse', ['192.0.2.1'], answer={})[1], 'Maltiverse: unrecognised response shape for `192.0.2.1`.')


if __name__ == '__main__':
    unittest.main()
