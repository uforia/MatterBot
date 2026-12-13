"""feed_health reads the feed addresses and judges an answer. No test here goes over the network."""

import datetime
import gzip
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

import feed_health  # noqa: E402

NOW = datetime.datetime(2026, 12, 13, tzinfo=datetime.timezone.utc)
RSS = (b'<?xml version="1.0"?><rss version="2.0"><channel><title>Blog</title>'
       b'<lastBuildDate>Sun, 13 Dec 2026 08:00:00 GMT</lastBuildDate>%s</channel></rss>')
ITEM = b'<item><title>One</title><pubDate>%s</pubDate></item>'
FRESH = RSS % (ITEM % b'Thu, 10 Dec 2026 22:27:11 +0000' + ITEM % b'Tue, 08 Dec 2026 16:08:24 +0000')
OLD = RSS % (ITEM % b'Wed, 31 Aug 2022 12:57:48 +0000')
ATOM = (b'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><updated>2026-12-13T08:00:00Z</updated>'
        b'<entry><title>One</title><updated>2026-12-01T10:00:00Z</updated></entry></feed>')
PAGE = b'<!DOCTYPE html><html><head><title>Blog</title></head><body>moved</body></html>'


def judge(body, status=200, final='', address='https://blog.example.com/feed/', **kwargs):
    return feed_health.judge(address, status, final or address, body, NOW, **kwargs)


class AddressTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def module(self, name, defaults, feed=True):
        (self.root / name).mkdir()
        (self.root / name / 'defaults.py').write_text(defaults)
        if feed:
            (self.root / name / 'feed.py').write_text('def query(settings=None):\n    return []\n')

    def test_url_and_urls_are_read_and_nothing_else(self):
        self.module('one', 'NAME = "One"\nURL = "https://one.example/feed/"\nBASEDETAILURL = "https://one.example/item/"\n')
        self.module('two', 'URLS = (\n    "https://two.example/a.xml", # a\n    "https://two.example/b.xml",\n)\n')
        self.module('three', 'URLS = {"news": ["http://three.example/rss"]}\n')
        self.assertEqual(feed_health.addresses(self.root), [
            ('one', 'https://one.example/feed/'), ('three', 'http://three.example/rss'),
            ('two', 'https://two.example/a.xml'), ('two', 'https://two.example/b.xml')])

    def test_a_placeholder_and_a_folder_that_is_no_feed_module_are_left_out(self):
        self.module('opencve', 'URL = "https://<your-opencve-instance-here>"\n')
        self.module('notafeed', 'URL = "https://x.example/feed/"\n', feed=False)
        self.module('broken', 'URL = "https://y.example/feed/\n')
        self.assertEqual(feed_health.addresses(self.root), [])

    def test_defaults_are_read_and_not_run(self):
        self.module('one', 'raise SystemExit("defaults.py was run")\nURL = "https://one.example/feed/"\n')
        self.assertEqual(feed_health.addresses(self.root), [('one', 'https://one.example/feed/')])

    def test_the_repository_names_addresses(self):
        found = feed_health.addresses(ROOT / 'modules')
        self.assertGreater(len(found), 150)
        self.assertTrue(all(address.startswith(('http://', 'https://')) for _, address in found))


class FetchTests(unittest.TestCase):
    def test_only_http_and_https_are_fetched(self):
        for address in ('file:///etc/hosts', 'ftp://example.com/feed.xml', 'feed.xml'):
            self.assertEqual(feed_health.fetch(address), (None, address, None, 'not an http or https address'))


class DecodeTests(unittest.TestCase):
    def test_gzip_is_read_with_or_without_the_header_saying_so(self):
        packed = gzip.compress(FRESH)
        self.assertEqual(feed_health.decode(packed, 'gzip'), FRESH)
        self.assertEqual(feed_health.decode(packed, ''), FRESH)

    def test_a_plain_body_is_left_alone(self):
        self.assertEqual(feed_health.decode(FRESH, None), FRESH)
        self.assertEqual(feed_health.decode(FRESH, 'identity'), FRESH)

    def test_what_cannot_be_read_is_none(self):
        self.assertIsNone(feed_health.decode(b'\x8b\x02\x80binary', 'br'))
        self.assertIsNone(feed_health.decode(b'\x1f\x8bnot really gzip', 'gzip'))


class InspectTests(unittest.TestCase):
    def test_a_feed_is_counted_and_dated_by_its_entries(self):
        kind, entries, newest = feed_health.inspect(FRESH)
        self.assertEqual((kind, entries, newest.date().isoformat()), ('feed', 2, '2026-12-10'))
        kind, entries, newest = feed_health.inspect(ATOM)
        self.assertEqual((kind, entries, newest.date().isoformat()), ('feed', 1, '2026-12-01'))

    def test_the_feeds_own_date_does_not_make_it_fresh(self):
        self.assertEqual(feed_health.inspect(OLD)[2].date().isoformat(), '2022-08-31')

    def test_other_answers(self):
        self.assertEqual(feed_health.inspect(PAGE)[0], 'html')
        self.assertEqual(feed_health.inspect(b'  \n')[0], 'empty')
        self.assertEqual(feed_health.inspect(b'[{"id": "EUVD-2026-1"}]')[0], 'json')
        self.assertEqual(feed_health.inspect(b'{"id": ')[0], 'other')
        self.assertEqual(feed_health.inspect(RSS % b'')[:2], ('feed', 0))


class JudgeTests(unittest.TestCase):
    def test_a_good_feed(self):
        self.assertEqual(judge(FRESH), ('ok', '2 entries'))
        self.assertEqual(judge(b'[]'), ('ok', 'JSON'))

    def test_no_answer_and_error_statuses(self):
        self.assertEqual(judge(None, status=None, failure='no answer (timeout)'), ('dark', 'no answer (timeout)'))
        self.assertEqual(judge(b'', status=404), ('dark', 'HTTP 404'))
        self.assertEqual(judge(b'', status=410), ('dark', 'HTTP 410'))
        for status in (401, 403, 429):
            self.assertEqual(judge(b'', status=status), ('refused', f'HTTP {status}'))

    def test_a_page_where_the_feed_was(self):
        self.assertEqual(judge(PAGE), ('dark', 'answers with a web page, not a feed'))
        self.assertEqual(judge(PAGE, final='https://www.example.org/blog'),
                         ('dark', 'answers with a web page, not a feed; redirects to https://www.example.org/blog'))
        self.assertEqual(judge(None)[0], 'dark')

    def test_a_feed_with_nothing_in_it(self):
        self.assertEqual(judge(RSS % b''), ('empty', 'a feed with no entries'))

    def test_a_feed_nobody_writes_any_more(self):
        self.assertEqual(judge(OLD), ('stale', 'newest entry 2022-08-31, 1564 days ago'))
        self.assertEqual(judge(OLD, stale_days=2000)[0], 'ok')

    def test_a_feed_at_another_host(self):
        self.assertEqual(judge(FRESH, final='https://www.example.org/feed/'), ('moved', 'redirects to https://www.example.org/feed/'))
        # http to https, or to www, is the same host.
        self.assertEqual(judge(FRESH, address='http://blog.example.com/feed', final='https://blog.example.com/feed/')[0], 'ok')
        self.assertEqual(judge(FRESH, address='https://example.com/feed', final='https://www.example.com/feed')[0], 'ok')


class ReportTests(unittest.TestCase):
    ROWS = [{'module': 'a', 'address': 'https://a.example/feed', 'state': 'ok', 'reason': '10 entries'},
            {'module': 'b', 'address': 'https://b.example/feed', 'state': 'dark', 'reason': 'HTTP 404'},
            {'module': 'b', 'address': 'https://b.example/two', 'state': 'stale', 'reason': 'newest entry 2022-08-31, 1564 days ago'}]

    def test_problems_first_and_a_count_at_the_end(self):
        self.assertEqual(feed_health.report(self.ROWS).split('\n'), [
            'dark (1)', '  b: https://b.example/feed', '      HTTP 404',
            'stale (1)', '  b: https://b.example/two', '      newest entry 2022-08-31, 1564 days ago',
            'feed_health: 3 addresses in 2 modules: 1 dark, 0 refused, 0 empty, 1 stale, 0 moved, 1 ok.'])

    def test_all_lists_the_good_ones_too(self):
        self.assertIn('ok (1)', feed_health.report(self.ROWS, everything=True))

    def test_check_fails_only_on_a_dark_address(self):
        real = feed_health.check
        self.addCleanup(setattr, feed_health, 'check', real)
        printed = []
        feed_health.print = lambda *args, **kwargs: printed.append(args)
        self.addCleanup(lambda: delattr(feed_health, 'print'))
        feed_health.check = lambda *args, **kwargs: self.ROWS
        self.assertEqual(feed_health.main(['--check', '--root', str(ROOT / 'modules')]), 1)
        self.assertEqual(feed_health.main(['--root', str(ROOT / 'modules')]), 0)
        feed_health.check = lambda *args, **kwargs: [row for row in self.ROWS if row['state'] != 'dark']
        self.assertEqual(feed_health.main(['--check', '--root', str(ROOT / 'modules')]), 0)


if __name__ == '__main__':
    unittest.main()
