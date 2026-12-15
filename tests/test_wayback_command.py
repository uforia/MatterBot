"""wayback looks up the URL of a page, not only of a site (#386), and shows what it finds as a card."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

AVAILABLE = {'url': 'x', 'archived_snapshots': {'closest': {
    'status': '200', 'available': True, 'url': 'http://web.archive.org/web/20261213054514/https://example.com/',
    'timestamp': '20261213054514'}}}
# Two lines as web.archive.org/cdx/search/cdx gave them on 2026-12-13, with the newline it ends on.
CDX = (b'com,example)/ 20020120142510 http://example.com:80/ text/html 200 HT2DYGA5UKZCPBSFVCV3JOBXGW2G5UUA 1792\n'
       b'com,example)/ 20020328012821 http://www.example.com:80/ text/html 200 UY3I2DT2AMWAY6DECFCFYMT5ZOTFHUCH 481\n')


class _Answer(harness._Response):
    def __init__(self, payload, raw=None, status=200):
        super().__init__(status, payload)
        self._raw = raw

    @property
    def content(self):
        return self._raw if self._raw is not None else super().content


def _run(typed, available=AVAILABLE, cdx=CDX, status=200, cdx_status=200):
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.wayback.command')
        asked = []

        class Session:
            def get(self, url=None, **kwargs):
                asked.append(url)
                return _Answer(None, cdx, cdx_status) if '/cdx/' in url else _Answer(available, status=status)

        command.requests.Session = Session
        result = to_legacy(command.process('@wayback', 'soc', 'alice', [typed], [], None))
        return '\n'.join(m['text'] for m in result['messages']), asked


def _rows(text):
    """The table's rows, without the card's copy of them."""
    return [line for line in text.split('\n') if line.startswith('| **') or line.startswith('| ***')]


class AcceptedTests(unittest.TestCase):
    def test_urls_that_were_refused_are_looked_up(self):
        for typed in ('https://example.com', 'http://example.com/', 'http://example.com/a/b.html',
                      'https://example.com/?q=1', 'https://example.com:8443/x', 'http://192.0.2.1/',
                      'http://[2001:db8::1]/x'):
            with self.subTest(typed=typed):
                text, asked = _run(typed)
                self.assertTrue(text.startswith(f'**Wayback Machine**\n\nWayback Machine result for `{typed}`:'))
                self.assertEqual(len(asked), 2)

    def test_the_url_is_encoded_in_both_requests(self):
        _, asked = _run('https://example.com/a?x=1&y=2')
        self.assertEqual(asked, [
            'https://archive.org/wayback/available?url=https%3A%2F%2Fexample.com%2Fa%3Fx%3D1%26y%3D2',
            'https://web.archive.org/cdx/search/cdx?url=https%3A%2F%2Fexample.com%2Fa%3Fx%3D1%26y%3D2'])

    def test_a_defanged_url_is_read(self):
        text, asked = _run('hxxps://example[.]com/a')
        self.assertIn('`https://example.com/a`', text)
        self.assertTrue(asked[0].endswith('url=https%3A%2F%2Fexample.com%2Fa'))

    def test_the_card(self):
        text, _ = _run('https://example.com/')
        self.assertEqual(_rows(text), [
            '| **Available** | `Yes` |',
            '| **HTTP Status** | `200` |',
            '| **Snapshots** | `2` |',
            '| ***Newest Snapshot*** |  |',
            '| **Time** | `December 13, 2026 at 05:45:14 UTC` |',
            '| **Link** | [Wayback Machine](http://web.archive.org/web/20261213054514/https://example.com/) |',
            '| ***Oldest Snapshot*** |  |',
            '| **Time** | `January 20, 2002 at 14:25:10 UTC` |',
            '| **Link** | [Wayback Machine](http://web.archive.org/web/20020120142510/https://example.com/) |',
        ])

    def test_the_snapshots_are_counted_without_the_empty_last_line(self):
        text, _ = _run('https://example.com/')
        self.assertIn('| **Snapshots** | `2` |', text)

    def test_no_snapshot_list_still_gives_the_newest(self):
        for cdx, cdx_status in ((b'', 200), (CDX, 503), (b'<html>busy</html>', 200)):
            with self.subTest(cdx=cdx, cdx_status=cdx_status):
                text, _ = _run('https://example.com/', cdx=cdx, cdx_status=cdx_status)
                self.assertIn('| ***Newest Snapshot*** |  |', text)
                self.assertNotIn('Oldest', text)
                self.assertNotIn('Snapshots**', text)

    def test_a_url_that_would_end_the_link_is_shown_as_text(self):
        # A `)` in the URL asked for ended the Markdown link to the oldest snapshot early.
        text, _ = _run('https://example.com/a)b')
        self.assertIn('| **Link** | `http://web.archive.org/web/20020120142510/https://example.com/a)b` |', text)
        self.assertNotIn('(http://web.archive.org/web/20020120142510/', text)

    def test_a_pipe_in_the_url_does_not_split_the_table(self):
        # On main the URL sat in the table's header row, and a `|` in it added a cell.
        text, _ = _run('https://example.com/a|b')
        self.assertTrue(text.startswith('**Wayback Machine**\n\nWayback Machine result for `https://example.com/a|b`:'))
        self.assertTrue(all(row.count('|') - row.count('\\|') == 3 for row in _rows(text)), _rows(text))

    def test_a_page_that_is_not_archived(self):
        text, _ = _run('http://example.com/a?x=1', available={'url': 'x', 'archived_snapshots': {}})
        self.assertEqual(text, "URL `http://example.com/a?x=1` is not present in the archive.org's Wayback Machine.")


class FailedTests(unittest.TestCase):
    def test_every_failed_answer_gets_a_reply(self):
        for status, available, expected in (
                (503, {}, 'The Wayback Machine answered HTTP 503.'),
                (429, {}, 'The Wayback Machine answered HTTP 429.'),
                (200, {}, 'The Wayback Machine sent no list of snapshots for `https://example.com/`.'),
                (200, [], 'The Wayback Machine sent no list of snapshots for `https://example.com/`.'),
                (200, {'archived_snapshots': 'none'}, 'The Wayback Machine sent no list of snapshots for `https://example.com/`.')):
            with self.subTest(status=status, available=available):
                text, asked = _run('https://example.com/', available=available, status=status)
                self.assertEqual(text, expected)
                self.assertEqual(len(asked), 1)

    def test_an_answer_it_cannot_read_is_a_failed_lookup(self):
        text, _ = _run('https://example.com/', available={'archived_snapshots': {'closest': {'url': 'x'}}})
        self.assertEqual(text, 'The Wayback Machine lookup failed; see the bot log for details.')


class RefusedTests(unittest.TestCase):
    def test_what_is_not_a_web_address_is_refused_and_not_sent(self):
        for typed in ('ftp://example.com/x', 'javascript://x', 'http:///nohost', 'http://[bad/'):
            with self.subTest(typed=typed):
                text, asked = _run(typed)
                self.assertIn("is not valid for archive.org's Wayback Machine.", text)
                self.assertEqual(asked, [])


if __name__ == '__main__':
    unittest.main()
