"""grayhat shows each bucket's newest file as a card, attaches every file as CSV, and answers every failed search."""

import csv
import importlib
import io
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

# 2025-12-01 00:00:00 UTC
DAY = 1764547200


def _files(count, path='a/test.txt'):
    return {'files': [{'id': n, 'bucket': f'bucket-{n}.example', 'fullPath': path, 'type': 'aws', 'size': n,
                       'lastModified': DAY + n} for n in range(count)]}


def _run(answer, status=200, params=('test',)):
    """(the result, its text, the requests made)."""
    with harness._isolated(REPO_ROOT) as wire:
        command = importlib.import_module('commands.grayhat.command')
        harness._set_keys(command.settings)
        wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, answer, None
        result = command.process('@grayhat', 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, list(wire.calls)


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| `')]


def _csv(result):
    [upload] = result['uploads']
    return list(csv.reader(io.StringIO(upload['bytes'].decode('utf-8'))))


class CardTests(unittest.TestCase):
    def test_the_newest_file_of_each_bucket_newest_first(self):
        answer = {'files': [
            {'bucket': 'a.example', 'fullPath': 'old.sql', 'type': 'aws', 'size': 1, 'lastModified': DAY},
            {'bucket': 'b.example', 'fullPath': 'b.txt', 'type': 'azure', 'size': 2, 'lastModified': str(DAY + 60)},
            {'bucket': 'a.example', 'fullPath': 'new.sql', 'type': 'aws', 'size': 3, 'lastModified': DAY + 3600}]}
        result, text, _ = _run(answer)
        self.assertIn('Grayhat Warfare: 2 bucket(s) with public files for `test`, and the newest file of each:', text)
        self.assertEqual(_rows(text), [
            '| `a.example` | `new.sql` | `aws` | `3` | `2025-12-01 01:00:00 UTC` |',
            '| `b.example` | `b.txt` | `azure` | `2` | `2025-12-01 00:01:00 UTC` |'])
        self.assertIn('_The attached CSV lists every file found: 3._', text)

    def test_a_long_list_stops_at_the_limit_and_says_what_is_left(self):
        result, text, _ = _run(_files(30))
        self.assertIn('Grayhat Warfare: 30 buckets with public files for `test`, the newest 25 and their newest file:', text)
        self.assertEqual(len(_rows(text)), 25)
        self.assertTrue(_rows(text)[0].startswith('| `bucket-29.example` |'))
        self.assertIn('_…and 5 more buckets._', text)

    def test_a_file_name_stays_in_its_cell(self):
        text = _run(_files(1, path='a|b`c\nd'))[1]
        self.assertIn('| `bucket-0.example` | `a¦bc d` |', text)

    def test_a_time_that_is_not_one_is_left_empty(self):
        text = _run({'files': [{'bucket': 'a.example', 'fullPath': 'x', 'type': 'aws', 'size': 1, 'lastModified': 'soon'}]})[1]
        self.assertEqual(_rows(text), ['| `a.example` | `x` | `aws` | `1` | - |'])


class CsvTests(unittest.TestCase):
    def test_every_file_oldest_first_with_a_column_for_each_key(self):
        answer = {'files': [{'bucket': 'a.example', 'fullPath': 'new', 'lastModified': DAY + 9},
                            {'bucket': 'a.example', 'fullPath': 'old', 'lastModified': DAY, 'extra': 'x'}]}
        rows = _csv(_run(answer)[0])
        self.assertEqual(rows, [['bucket', 'fullPath', 'lastModified', 'extra'],
                                ['a.example', 'old', str(DAY), 'x'],
                                ['a.example', 'new', str(DAY + 9), '']])

    def test_a_cell_a_spreadsheet_would_run_is_text(self):
        # A file name in a public bucket is chosen by whoever made the bucket.
        answer = {'files': [{'bucket': '=HYPERLINK("https://evil.example")', 'fullPath': '+1', 'type': '@x', 'size': '-2'}]}
        self.assertEqual(_csv(_run(answer)[0])[1], ["'=HYPERLINK(\"https://evil.example\")", "'+1", "'@x", "'-2"])


class RequestTests(unittest.TestCase):
    def test_the_keywords_go_as_a_parameter(self):
        # In the URL itself, an & would start another parameter and a # would end the query.
        _, _, calls = _run(_files(1), params=('a&b', '#c'))
        self.assertEqual([call['url'] for call in calls], ['https://buckets.grayhatwarfare.com/api/v2/files'])
        self.assertEqual(json.loads(calls[0]['params']), {'keywords': 'a&b #c'})

    def test_every_failed_answer_gets_a_reply(self):
        for status, answer, expected in (
                (400, {}, 'Grayhat Warfare refused the search for `test` (HTTP 400).'),
                (401, {}, 'Grayhat Warfare refused the key (HTTP 401).'),
                (403, {}, 'Grayhat Warfare refused the key (HTTP 403).'),
                (429, {}, 'Grayhat Warfare: rate-limited (HTTP 429).'),
                (500, ValueError('not JSON'), 'Grayhat Warfare answered HTTP 500 to the search for `test`.'),
                (200, ValueError('not JSON'), 'Grayhat Warfare sent no list of files for `test`.'),
                (200, {'files': 'x'}, 'Grayhat Warfare sent no list of files for `test`.'),
                (200, {'files': []}, 'Grayhat Warfare has no public files for `test`.')):
            with self.subTest(status=status, answer=answer):
                self.assertEqual(_run(answer, status)[1], expected)

    def test_the_search_is_echoed_in_its_code_span(self):
        text = _run({'files': []}, params=('a`b', '@all'))[1]
        self.assertEqual(text, 'Grayhat Warfare has no public files for `ab @all`.')


if __name__ == '__main__':
    unittest.main()
