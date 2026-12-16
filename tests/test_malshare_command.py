"""malshare shows a sample's record as a card, whatever the case of MalShare's keys, and its sources defanged."""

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
SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
# The keys as MalShare's clients read them; its documentation shows no answer.
RECORD = {'MD5': MD5, 'SHA1': 'da39a3ee5e6b4b0d3255bfef95601890afd80709', 'SHA256': SHA256, 'SSDEEP': '3:abc:def',
          'F_TYPE': 'PE32', 'FILENAMES': ['a.exe', 'b.exe'], 'SOURCES': ['http://bad.example.com/a.exe', 'HTTPS://c.example/x']}


class _Answer:
    def __init__(self, status, text):
        self.status_code, self.text = status, text

    def json(self):
        return json.loads(self.text)


def _run(status=200, answer=None, params=(MD5,)):
    """(the result, its text, the requests: (url, params))."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.malshare.command')
        command.settings.APIURL['malshare']['key'] = 'k3y'
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs.get('params')))
            return _Answer(status, answer if isinstance(answer, str) else json.dumps(answer))

        command.requests.get = get
        result = command.process('@malshare', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **')]


class CardTests(unittest.TestCase):
    def test_a_record_in_capitals(self):
        # On main, the module read only lower-case keys: "no record" for every answer like this one.
        result, text, asked = _run(answer=RECORD)
        self.assertEqual(asked, [('https://malshare.com/api.php', {'api_key': 'k3y', 'action': 'details', 'hash': MD5})])
        self.assertIn(f'MalShare record for `{MD5}` (md5):', text)
        self.assertEqual(_rows(text), [
            f'| **MD5** | `{MD5}` |', '| **SHA1** | `da39a3ee5e6b4b0d3255bfef95601890afd80709` |', f'| **SHA256** | `{SHA256}` |',
            '| **ssdeep** | `3:abc:def` |', '| **File Type** | `PE32` |', '| **File Names** | `a.exe, b.exe` |',
            f'| **Reference** | [MalShare sample](https://malshare.com/sample.php?action=detail&hash={SHA256}) |'])
        self.assertEqual(result['responses'][0]['tone'], 'danger')

    def test_a_record_in_lower_case(self):
        record = {key.lower(): value for key, value in RECORD.items()}
        self.assertEqual(_rows(_run(answer=record)[1]), _rows(_run(answer=RECORD)[1]))

    def test_the_sources_are_defanged(self):
        text = _run(answer=RECORD)[1]
        self.assertIn('Sources (2 of 2)', text)
        # Every dot of the host, not only the first.
        self.assertIn('- **Source**: `hxxp://bad[.]example[.]com/a.exe`', text)
        self.assertIn('- **Source**: `hxxps://c[.]example/x`', text)

    def test_the_link_is_only_for_a_sha256_hash(self):
        text = _run(answer=dict(RECORD, SHA256='x](https://evil.example)'))[1]
        self.assertIn(f'[MalShare sample](https://malshare.com/sample.php?action=detail&hash={MD5})', text)
        self.assertIn('| **SHA256** | `x](https://evil.example)` |', text)  # as data, in its code span


class AnswerTests(unittest.TestCase):
    def test_an_error_answer_is_shown_as_data(self):
        answer = {'ERROR': {'CODE': 404, 'MESSAGE': 'Sample not found by hash `x` @all'}}
        self.assertEqual(_run(answer=answer)[1], 'MalShare: `Sample not found by hash x @all`')

    def test_a_record_without_a_hash_is_no_record(self):
        self.assertEqual(_run(answer={'F_TYPE': 'PE32'})[1], f'MalShare: no record for `{MD5}`.')


if __name__ == '__main__':
    unittest.main()
