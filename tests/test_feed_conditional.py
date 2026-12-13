"""feedutils.parse() asks a feed only for what changed, when it has somewhere to remember what it saw."""

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

MODULES = Path(__file__).resolve().parent.parent / 'modules'
sys.path.insert(0, str(MODULES))
import feedutils  # noqa: E402
sys.path.remove(str(MODULES))

URL = 'https://blog.example/feed/'


class FakeServer:
    """Stands in for feedparser and the feed's server: answers 304 when given the current ETag back."""

    def __init__(self):
        self.etag, self.modified, self.entries, self.status = '"v1"', 'Sun, 13 Dec 2026 08:00:00 GMT', ['one'], 200
        self.asked = []
        # A feed behind a redirect: feedparser reports the redirect's status on every
        # answer, the unchanged one too, as it did for http://krebsonsecurity.com/feed/
        # on 2026-12-13 (301, no entries, no version, and its note).
        self.redirect, self.note = None, True

    def parse(self, source, **kwargs):
        self.asked.append(kwargs)
        if self.status != 200:
            return {'entries': [], 'status': self.status, 'version': ''}
        same = (self.etag and kwargs.get('etag') == self.etag) or (self.modified and kwargs.get('modified') == self.modified)
        if same:
            answer = {'entries': [], 'status': self.redirect or 304, 'version': '', 'bozo': False}
            if self.note:
                answer['debug_message'] = ('The feed has not changed since you last checked, so the server sent no data.  '
                                           'This is a feature, not a bug!')
            return answer
        answer = {'entries': list(self.entries), 'status': self.redirect or 200, 'version': 'rss20'}
        if self.etag:
            answer['etag'] = self.etag
        if self.modified:
            answer['modified'] = self.modified
        return answer


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / 'mod.fetches.json'
        self.server = FakeServer()
        saved = sys.modules.get('feedparser')
        sys.modules['feedparser'] = types.SimpleNamespace(parse=self.server.parse)
        self.addCleanup(lambda: sys.modules.pop('feedparser') if saved is None else sys.modules.__setitem__('feedparser', saved))
        self.now = 1_000_000.0
        real_time = feedutils.time.time
        feedutils.time.time = lambda: self.now
        self.addCleanup(setattr, feedutils.time, 'time', real_time)
        self.addCleanup(feedutils.remember_fetches_in, None)
        feedutils.remember_fetches_in(str(self.file))

    def entries(self, source=URL, **kwargs):
        return feedutils.parse(source, **kwargs)['entries']


class ConditionalTests(Case):
    def test_the_first_request_is_plain_and_the_next_gives_the_values_back(self):
        self.assertEqual(self.entries(agent='x'), ['one'])
        self.assertEqual(self.server.asked, [{'agent': 'x'}])
        self.assertEqual(self.entries(agent='x'), [])          # not changed: nothing to post
        self.assertEqual(self.server.asked[1], {'agent': 'x', 'etag': '"v1"', 'modified': 'Sun, 13 Dec 2026 08:00:00 GMT'})

    def test_a_feed_that_changed_is_read(self):
        self.entries()
        self.server.etag, self.server.modified, self.server.entries = '"v2"', 'Sun, 13 Dec 2026 09:00:00 GMT', ['two', 'one']
        self.assertEqual(self.entries(), ['two', 'one'])
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.server.asked[-1]['etag'], '"v2"')

    def test_every_feed_is_read_in_full_again_after_six_hours(self):
        self.entries()
        self.now += feedutils.FULL_FETCH_EVERY - 1
        self.assertEqual(self.entries(), [])
        self.now += 1
        self.assertEqual(self.entries(), ['one'])
        self.assertEqual(self.server.asked[-1], {})
        self.assertEqual(self.entries(), [])                   # and the six hours start again

    def test_an_unchanged_feed_does_not_put_off_the_full_read(self):
        self.entries()
        for _ in range(5):
            self.now += feedutils.FULL_FETCH_EVERY / 5
            self.entries()
        self.assertEqual(self.server.asked[-1], {})

    def test_a_server_that_sends_neither_value_is_asked_in_full_every_time(self):
        self.server.etag = self.server.modified = None
        self.assertEqual((self.entries(), self.entries()), (['one'], ['one']))
        self.assertEqual(self.server.asked, [{}, {}])
        self.assertEqual(json.loads(self.file.read_text()), {})

    def test_each_address_has_its_own_values(self):
        self.entries(URL)
        self.assertEqual(self.entries('https://other.example/feed'), ['one'])   # not asked with the first one's values
        self.assertEqual(self.server.asked[-1], {})
        self.assertEqual(sorted(json.loads(self.file.read_text())), [URL, 'https://other.example/feed'])

    def test_a_failed_fetch_still_raises_and_keeps_the_values(self):
        self.entries()
        self.server.status = 503
        with self.assertRaisesRegex(feedutils.FeedFetchError, 'HTTP 503'):
            self.entries()
        self.server.status = 200
        self.assertEqual(self.entries(), [])

    def test_a_callers_own_values_are_left_alone(self):
        self.entries()
        self.entries(etag='"mine"')
        self.assertEqual(self.server.asked[-1], {'etag': '"mine"'})


class SwitchedOffTests(Case):
    def test_without_a_file_every_request_is_plain(self):
        feedutils.remember_fetches_in(None)
        self.assertEqual((self.entries(), self.entries()), (['one'], ['one']))
        self.assertEqual(self.server.asked, [{}, {}])
        self.assertFalse(self.file.exists())

    def test_a_feed_handed_over_as_bytes_is_not_remembered(self):
        self.assertEqual(self.entries(b'<rss/>'), ['one'])
        self.assertFalse(self.file.exists())

    def test_a_file_that_cannot_be_read_or_written_costs_only_the_saving(self):
        self.file.write_text('{not json')
        self.assertEqual(self.entries(), ['one'])
        self.assertEqual(self.entries(), [])
        feedutils.remember_fetches_in(str(self.file.parent / 'missing' / 'x.json'))
        self.assertEqual((self.entries(), self.entries()), (['one'], ['one']))

    def test_an_address_not_asked_for_a_month_is_forgotten(self):
        self.entries('https://old.example/feed')
        self.now += 31 * 86400
        self.entries()
        self.assertEqual(sorted(json.loads(self.file.read_text())), [URL])

    def test_304_alone_is_not_a_failed_fetch(self):
        self.assertIsNone(feedutils.fetch_failure({'entries': [], 'status': 304, 'version': ''}))
        self.assertEqual(feedutils.fetch_failure({'entries': [], 'status': 200, 'version': ''}), 'response is not a feed')


class RedirectTests(Case):
    """An unchanged feed behind a redirect is unchanged, not "response is not a feed"."""

    def test_an_unchanged_feed_behind_a_redirect_is_nothing_new(self):
        for status in (301, 302, 307, 308):
            with self.subTest(status=status):
                self.file.unlink(missing_ok=True)
                self.server.redirect = status
                self.assertEqual(self.entries(), ['one'])
                self.assertEqual(self.entries(), [])
                self.assertEqual(self.entries(), [])        # and its values are kept for the next ask
                self.assertEqual(self.server.asked[-1]['etag'], '"v1"')

    def test_without_feedparsers_note_too(self):
        self.server.redirect, self.server.note = 301, False
        self.entries()
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.server.asked[-1]['etag'], '"v1"')

    def test_it_does_not_put_off_the_full_read(self):
        self.server.redirect = 301
        self.entries()
        self.now += feedutils.FULL_FETCH_EVERY - 60
        self.assertEqual(self.entries(), [])
        self.now += 120
        self.assertEqual(self.entries(), ['one'])
        self.assertNotIn('etag', self.server.asked[-1])

    def test_a_redirect_to_something_that_is_no_feed_still_raises(self):
        # No conditional request was sent, so an empty answer cannot mean "unchanged".
        sys.modules['feedparser'] = types.SimpleNamespace(
            parse=lambda source, **kwargs: {'entries': [], 'status': 301, 'version': '', 'bozo': False})
        with self.assertRaises(feedutils.FeedFetchError) as raised:
            feedutils.parse(URL)
        self.assertEqual(str(raised.exception), 'response is not a feed')

    def test_a_page_that_is_no_feed_in_answer_to_a_conditional_request_still_raises(self):
        self.entries()
        sys.modules['feedparser'] = types.SimpleNamespace(
            parse=lambda source, **kwargs: {'entries': [], 'status': 200, 'version': '', 'bozo': True,
                                            'bozo_exception': ValueError('text/html is not an XML media type')})
        with self.assertRaises(feedutils.FeedFetchError):
            feedutils.parse(URL)

    def test_fetch_failure_reads_the_note(self):
        note = 'The feed has not changed since you last checked, so the server sent no data.  This is a feature, not a bug!'
        self.assertIsNone(feedutils.fetch_failure({'entries': [], 'status': 301, 'version': '', 'debug_message': note}))
        self.assertEqual(feedutils.fetch_failure({'entries': [], 'status': 301, 'version': ''}), 'response is not a feed')


if __name__ == '__main__':
    unittest.main()
