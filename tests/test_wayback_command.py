"""wayback looks up the URL of a page, not only of a site (#386)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

AVAILABLE = {'url': 'x', 'archived_snapshots': {'closest': {
    'status': '200', 'available': True, 'url': 'http://web.archive.org/web/20261213054514/https://example.com/',
    'timestamp': '20261213054514'}}}
# Two lines as web.archive.org/cdx/search/cdx gave them on 2026-12-13, with the newline it ends on.
CDX = (b'com,example)/ 20020120142510 http://example.com:80/ text/html 200 HT2DYGA5UKZCPBSFVCV3JOBXGW2G5UUA 1792\n'
       b'com,example)/ 20020328012821 http://www.example.com:80/ text/html 200 UY3I2DT2AMWAY6DECFCFYMT5ZOTFHUCH 481\n')


class _Answer(harness._Response):
    def __init__(self, payload, raw=None):
        super().__init__(200, payload)
        self._raw = raw

    @property
    def content(self):
        return self._raw if self._raw is not None else super().content


def _run(typed, available=AVAILABLE, cdx=CDX):
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.wayback.command')
        asked = []

        class Session:
            def get(self, url=None, **kwargs):
                asked.append(url)
                return _Answer(None, cdx) if '/cdx/' in url else _Answer(available)

        command.requests.Session = Session
        result = command.process('@wayback', 'soc', 'alice', [typed], [], None)
        return '\n'.join(m['text'] for m in result['messages']), asked


class AcceptedTests(unittest.TestCase):
    def test_urls_that_were_refused_are_looked_up(self):
        for typed in ('https://example.com', 'http://example.com/', 'http://example.com/a/b.html',
                      'https://example.com/?q=1', 'https://example.com:8443/x', 'http://192.0.2.1/',
                      'http://[2001:db8::1]/x'):
            with self.subTest(typed=typed):
                text, asked = _run(typed)
                self.assertIn(f'| Wayback Machine result | `{typed}` |', text)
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

    def test_the_snapshots_are_counted_without_the_empty_last_line(self):
        text, _ = _run('https://example.com/')
        self.assertIn('| **Number Of Snapshots** | 2 |', text)
        self.assertIn('| **Oldest Snapshot Time** | `January 20, 2002 at 14:25:10 UTC` |', text)

    def test_no_snapshot_list_still_gives_the_newest(self):
        text, _ = _run('https://example.com/', cdx=b'')
        self.assertIn('**Newest Snapshot Time**', text)
        self.assertNotIn('Oldest', text)

    def test_a_page_that_is_not_archived(self):
        text, _ = _run('http://example.com/a?x=1', available={'url': 'x', 'archived_snapshots': {}})
        self.assertEqual(text, "URL `http://example.com/a?x=1` is not present in the archive.org's Wayback Machine.")


class RefusedTests(unittest.TestCase):
    def test_what_is_not_a_web_address_is_refused_and_not_sent(self):
        for typed in ('ftp://example.com/x', 'javascript://x', 'http:///nohost', 'http://[bad/'):
            with self.subTest(typed=typed):
                text, asked = _run(typed)
                self.assertIn("is not valid for archive.org's Wayback Machine.", text)
                self.assertEqual(asked, [])


if __name__ == '__main__':
    unittest.main()
