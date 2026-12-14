"""matterfeed keeps the posts it sent in the feed store (Modules.feedstore, #434), and reads their articles (#437)."""

import logging
import os
import sqlite3
import sys
import textwrap
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_matterfeed_failures import MatterfeedTestCase  # noqa: E402

if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))
import feedarticles  # noqa: E402
import feedstore  # noqa: E402

FEED = """
    import feedutils
    def query(settings=None):
        return [[channel, feedutils.identified(text, link)] for channel, text, link in %r]
"""


def entry(number, mention='CVE-2026-1234', channel='news'):
    return (channel, f'Blog: [Post {number} about {mention}](https://blog.example/{number})',
            f'https://blog.example/{number}')


class StoreCase(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.name = self.add_module('blog', FEED % [entry(0)])
        self.manager.feedmap['MODULES'][self.name]['NAME'] = 'Blog'
        self.store = str(self.tmp / 'posts.db')
        self.runs = 0

    def configure(self, **modules):
        self._patch('options', types.SimpleNamespace(debug=False, Modules=modules))

    def serve(self, entries, expect=True):
        feed = self.modules_dir / self.name / 'feed.py'
        feed.write_text(textwrap.dedent(FEED % list(entries)))
        self.runs += 1
        os.utime(feed, (self.runs, self.runs))
        before = len(self.posted)
        self.assertIs(expect, self.manager.runModule(self.name))
        return self.posted[before:]

    def found(self, value):
        posts, _total = feedstore.search(value, path=self.store, days=365)
        return [(post['module'], post['link']) for post in posts]


class StoreTests(StoreCase):
    def test_a_sent_post_is_kept_with_its_link(self):
        self.configure(feedstore=self.store)
        self.serve([entry(0)])                                   # the first run posts nothing
        self.assertFalse(os.path.exists(self.store))
        self.assertEqual(self.serve([entry(0), entry(1)]), [entry(1)[1]])
        self.assertEqual(self.found('CVE-2026-1234'), [('blog', 'https://blog.example/1')])
        self.assertIn('Stored   : blog 1 post(s) in the feed store ' + self.store + ' ...',
                      self.logged(logging.INFO))

    def test_off_unless_configured(self):
        self.configure()
        self.serve([entry(0)])
        self.serve([entry(0), entry(1)])
        self.assertFalse(os.path.exists(self.store))
        self.assertFalse([line for line in self.logged(logging.INFO) if line.startswith('Stored')])

    def test_a_post_mattermost_did_not_take_is_not_kept(self):
        self.configure(feedstore=self.store)
        self.serve([entry(0)])
        self.manager.handleMsg = lambda channel, module_name, content, uploads=None: False
        self.serve([entry(0), entry(1)], expect=False)
        self.assertFalse(os.path.exists(self.store))

    def test_a_post_to_two_channels_is_kept_once(self):
        self.configure(feedstore=self.store)
        self.manager.feedmap['MODULES'][self.name]['CHANNELS'] = ['soc']
        self.serve([entry(0)])
        self.assertEqual(len(self.serve([entry(0), entry(1)])), 2)
        self.assertEqual(self.found('CVE-2026-1234'), [('blog', 'https://blog.example/1')])

    def test_each_entry_of_a_batch_is_kept_on_its_own(self):
        self.configure(feedstore=self.store, batch_posts=True)
        self.serve([entry(0)])
        self.assertEqual(len(self.serve([entry(0), entry(1), entry(2, mention='T1059.001')])), 1)
        self.assertEqual(self.found('CVE-2026-1234'), [('blog', 'https://blog.example/1')])
        self.assertEqual(self.found('T1059'), [('blog', 'https://blog.example/2')])

    def test_a_module_that_logs_in_is_kept_only_when_named(self):
        (self.modules_dir / self.name / 'defaults.py').write_text('NAME = "Blog"\nLOGS_IN = True\n')
        self.configure(feedstore=self.store)
        self.serve([entry(0)])
        self.serve([entry(0), entry(1)])
        self.assertFalse(os.path.exists(self.store))
        self.configure(feedstore=self.store, feedstore_private=['blog'])
        self.serve([entry(0), entry(1), entry(2)])
        self.assertEqual(self.found('CVE-2026-1234'), [('blog', 'https://blog.example/2')])

    def test_a_store_that_cannot_be_written_does_not_fail_the_run(self):
        os.mkdir(self.store)                                     # a directory, not a database
        self.configure(feedstore=self.store)
        self.serve([entry(0)])
        self.assertEqual(self.serve([entry(0), entry(1)]), [entry(1)[1]])
        errors = self.logged(logging.ERROR)
        self.assertEqual(len(errors), 1)
        self.assertIn('blog could not keep its posts in the feed store', errors[0])
        self.assertIn('they were posted, but cannot be searched for', errors[0])

    def test_a_bad_setting_does_not_fail_the_run(self):
        self.configure(feedstore=self.store, feedstore_private=[['not', 'a', 'name']])
        self.serve([entry(0)])
        self.assertEqual(self.serve([entry(0), entry(1)]), [entry(1)[1]])
        self.assertIn('blog could not keep its posts in the feed store', self.logged(logging.ERROR)[0])

    def test_debug_mode_keeps_nothing(self):
        self._patch('options', types.SimpleNamespace(debug=True, Modules={'feedstore': self.store}))
        self.manager.storePosts(self.name, [('Blog: CVE-2026-1234', None)])
        self.assertFalse(os.path.exists(self.store))



class ArticleTests(StoreCase):
    """Reading the articles of the modules in Modules.feedstore_articles (#437)."""

    PAGES = {
        'https://blog.example/1': '<p>C2 185.196.9[.]74 and evil[.]example[.]net, see blog[.]example</p>',
        'https://blog.example/2': '<p>Nothing to see.</p>',
    }

    def setUp(self):
        super().setUp()
        self.fetched = []
        self._patch_fetch(self.fake_fetch)

    def _patch_fetch(self, fetch):
        patcher = mock.patch.object(feedarticles, 'fetch', fetch)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_fetch(self, url):
        self.fetched.append(url)
        if url not in self.PAGES:
            raise feedarticles.FetchError('HTTP 503')
        return self.PAGES[url]

    def articles_on(self, **more):
        self.configure(feedstore=self.store, feedstore_articles=['blog'], **more)

    def post_new(self, *numbers):
        self.serve([entry(0)])
        self.serve([entry(0)] + [entry(n, mention='a loader') for n in numbers])

    def test_the_article_of_a_sent_post_is_read_after_the_cycle(self):
        self.articles_on()
        self.post_new(1)
        self.assertEqual(self.fetched, [])                        # not while posting
        self.manager.readArticles()
        self.assertEqual(self.fetched, ['https://blog.example/1'])
        self.assertEqual(self.found('185.196.9.74'), [('blog', 'https://blog.example/1')])
        self.assertEqual(self.found('evil.example.net'), [('blog', 'https://blog.example/1')])
        self.assertEqual(self.found('blog.example'), [])          # the article's own site
        self.assertIn('Articles : read 1, 2 indicator(s) kept, 0 to try again, 0 given up ...',
                      self.logged(logging.INFO))
        self.manager.readArticles()
        self.assertEqual(len(self.fetched), 1)                    # read once

    def test_an_article_with_nothing_drops_its_post(self):
        self.articles_on()
        self.post_new(2)
        self.manager.readArticles()
        self.assertEqual(feedstore.due_articles(self.store, 10), [])
        db = sqlite3.connect(self.store)
        self.addCleanup(db.close)
        self.assertEqual(db.execute('SELECT COUNT(*) FROM posts').fetchone()[0], 0)

    def test_off_unless_named(self):
        self.configure(feedstore=self.store)
        self.post_new(1)
        self.manager.readArticles()
        self.assertEqual(self.fetched, [])
        self.assertFalse(os.path.exists(self.store))              # no mention, no article: nothing kept

    def test_never_for_a_leak_site_or_a_module_that_logs_in(self):
        self.serve([entry(0)])
        for number, line in enumerate(('LEAK_SITE = True', 'LOGS_IN = True'), start=1):
            with self.subTest(line=line):
                (self.modules_dir / self.name / 'defaults.py').write_text(f'NAME = "Blog"\n{line}\n')
                self.articles_on(feedstore_private=['blog'])
                errors = len(self.logged(logging.ERROR))
                self.serve([entry(0), entry(number), entry(10 + number, mention='a loader')])
                self.manager.readArticles()
                self.assertEqual(self.fetched, [])
                self.assertEqual(feedstore.due_articles(self.store, 10, now=9e12), [])
                self.assertIn('its articles are not read', self.logged(logging.ERROR)[errors])

    def test_one_that_fails_is_tried_again_later(self):
        self.articles_on()
        self.post_new(3)
        self.manager.readArticles()
        self.assertEqual(len(feedstore.due_articles(self.store, 10, now=9e12)), 1)
        self.assertIn('Articles : https://blog.example/3 not read (HTTP 503), trying again later ...',
                      self.logged(logging.INFO))

    def test_an_unexpected_error_counts_against_that_article_only(self):
        self.articles_on()
        self.post_new(3, 1)
        real = self.fake_fetch

        def fetch(url):
            if url.endswith('/3'):
                self.fetched.append(url)
                raise RuntimeError('boom')
            return real(url)
        self._patch_fetch(fetch)
        self.manager.readArticles()
        self.assertEqual(self.found('185.196.9.74'), [('blog', 'https://blog.example/1')])
        self.assertIn('Articles : https://blog.example/3 not read (RuntimeError), trying again later ...',
                      self.logged(logging.INFO))
        self.manager.readArticles()
        self.assertEqual(self.fetched.count('https://blog.example/3'), 1)   # not first in line again

    def test_the_cycle_reads_no_more_than_its_share(self):
        self.articles_on()
        self.post_new(1, 2, 3)
        self._patch('ARTICLES_PER_CYCLE', 2)
        self.manager.readArticles()
        self.assertEqual(len(self.fetched), 2)
        self._patch('ARTICLE_SECONDS', 0)
        self.manager.readArticles()
        self.assertEqual(len(self.fetched), 2)                    # past the time it may take

    def test_no_warninglists_no_reading_and_no_failed_loop(self):
        self.articles_on()
        self.post_new(1)
        with mock.patch.object(feedarticles, 'WARNINGLISTS', self.tmp / 'nowhere'):
            self.manager.readArticles()
        self.assertEqual(self.fetched, [])
        self.assertIn('articles not read: ValueError', self.logged(logging.ERROR)[-1])

    def test_debug_mode_reads_nothing(self):
        self.articles_on()
        self.post_new(1)
        self._patch('options', types.SimpleNamespace(debug=True, Modules={'feedstore': self.store,
                                                                           'feedstore_articles': ['blog']}))
        self.manager.readArticles()
        self.assertEqual(self.fetched, [])


if __name__ == '__main__':
    unittest.main()
