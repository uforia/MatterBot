"""feedutils.rss_query(): the query() of every module that only posts a feed's newest entries."""

import sys
import types
import unittest
from pathlib import Path

MODULES = Path(__file__).resolve().parent.parent / 'modules'
sys.path.insert(0, str(MODULES))
import feedutils  # noqa: E402
sys.path.remove(str(MODULES))


class Entry(dict):
    """Stands in for a feedparser entry: a dict whose keys are attributes too."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"object has no attribute '{name}'")


def entry(title='One', link='https://blog.example/one', **more):
    return Entry(title=title, link=link, **more)


class Case(unittest.TestCase):
    def setUp(self):
        self.feeds, self.asked = {}, []
        real_parse, real_clean = feedutils.parse, feedutils.clean_description
        self.addCleanup(setattr, feedutils, 'parse', real_parse)
        self.addCleanup(setattr, feedutils, 'clean_description', real_clean)
        feedutils.parse = self.parse
        # The real one needs bs4, which the test run does not have.
        feedutils.clean_description = lambda description, max_length=400: f'<{description}>'

    def parse(self, url, **kwargs):
        self.asked.append((url, kwargs))
        feed = self.feeds[url]
        if isinstance(feed, Exception):
            raise feed
        return types.SimpleNamespace(entries=feed)

    def settings(self, **more):
        values = dict(NAME='Blog', CHANNELS=('news',), ENTRIES=10)
        values.update(more)
        return types.SimpleNamespace(**values)


class OneFeedTests(Case):
    URL = 'https://blog.example/feed/'

    def query(self, entries, **more):
        self.feeds[self.URL] = entries
        return feedutils.rss_query(self.settings(URL=self.URL, **more))

    def test_a_post_per_entry_and_channel_in_the_feeds_order(self):
        posts = self.query([entry('One'), entry('Two', 'https://blog.example/two')], CHANNELS=('news', 'cti'))
        self.assertEqual(posts, [['news', 'Blog: [One](https://blog.example/one)'],
                                 ['cti', 'Blog: [One](https://blog.example/one)'],
                                 ['news', 'Blog: [Two](https://blog.example/two)'],
                                 ['cti', 'Blog: [Two](https://blog.example/two)']])

    def test_the_post_is_what_the_modules_built_themselves(self):
        # NAME + ': [' + title + '](' + link + ')', then '\n>' + description + '\n'.
        self.assertEqual(self.query([entry(description='Text.')]),
                         [['news', 'Blog: [One](https://blog.example/one)\n><Text.>\n']])

    def test_an_entry_without_a_description_or_with_an_empty_one(self):
        self.assertEqual(self.query([entry(), entry('Two', 'https://blog.example/two', description='')]),
                         [['news', 'Blog: [One](https://blog.example/one)'], ['news', 'Blog: [Two](https://blog.example/two)']])

    def test_no_more_entries_than_the_setting_says(self):
        entries = [entry(str(n), f'https://blog.example/{n}') for n in range(30)]
        self.assertEqual(len(self.query(entries, ENTRIES=10)), 10)
        self.assertEqual(len(self.query(entries[:3], ENTRIES=10)), 3)

    def test_it_asks_with_the_modules_user_agent(self):
        self.query([entry()])
        self.assertEqual(self.asked, [(self.URL, {'agent': 'MatterBot RSS Automation 1.0'})])

    def test_a_feed_that_cannot_be_fetched_raises(self):
        self.feeds[self.URL] = feedutils.FeedFetchError('HTTP 404')
        with self.assertRaises(feedutils.FeedFetchError):
            feedutils.rss_query(self.settings(URL=self.URL))

    def test_a_title_cannot_end_its_own_link(self):
        posts = self.query([entry('[DxBP] Part 2](https://evil.example/) [x')])
        self.assertEqual(posts[0][1], 'Blog: [\\[DxBP\\] Part 2\\](https://evil.example/) \\[x](https://blog.example/one)')

    def test_a_title_stays_on_one_line_and_is_otherwise_left_alone(self):
        self.assertEqual(self.query([entry('Stealer Logs\nand\tBreaches')])[0][1],
                         'Blog: [Stealer Logs and Breaches](https://blog.example/one)')
        title = 'Kali365\xa0Targets  US \u2014 “orgs” & <more>'
        self.assertEqual(self.query([entry(title)])[0][1], f'Blog: [{title}](https://blog.example/one)')

    def test_a_link_cannot_end_itself(self):
        self.assertEqual(self.query([entry(link='https://blog.example/a (b)/<c>')])[0][1],
                         'Blog: [One](https://blog.example/a%20%28b%29/%3Cc%3E)')

    def test_a_link_without_a_host_is_read_against_the_feed(self):
        self.assertEqual(self.query([entry(link='/posts/one/')])[0][1], 'Blog: [One](https://blog.example/posts/one/)')

    def test_an_entry_that_links_nowhere_is_left_out(self):
        for link in ('', 'javascript:alert(1)', 'mailto:a@example.com'):
            self.assertEqual(self.query([entry(link=link), entry('Two', 'https://blog.example/two')]),
                             [['news', 'Blog: [Two](https://blog.example/two)']])
        self.assertEqual(self.query([Entry(title='No link at all')]), [])

    def test_an_entry_without_a_title_shows_its_link(self):
        self.assertEqual(self.query([Entry(link='https://blog.example/one')]),
                         [['news', 'Blog: [https://blog.example/one](https://blog.example/one)']])


class SeveralFeedsTests(Case):
    def test_the_posts_of_every_feed_and_the_feeds_that_failed(self):
        self.feeds = {'https://a.example/feed': [entry('A', 'https://a.example/1')],
                      'https://b.example/feed': feedutils.FeedFetchError('HTTP 403'),
                      'https://c.example/feed': [entry('C', 'https://c.example/1')]}
        result = feedutils.rss_query(self.settings(URLS=tuple(self.feeds)))
        self.assertIsInstance(result, feedutils.FeedResult)
        self.assertEqual(result.items, [['news', 'Blog: [A](https://a.example/1)'], ['news', 'Blog: [C](https://c.example/1)']])
        self.assertEqual(result.errors, [('https://b.example/feed', 'HTTP 403')])


class ModuleTests(unittest.TestCase):
    def test_the_modules_that_use_it_have_what_it_reads(self):
        using = [path.parent for path in MODULES.glob('*/feed.py') if 'feedutils.rss_query(' in path.read_text()]
        self.assertGreater(len(using), 100)
        for module in using:
            with self.subTest(module=module.name):
                values = {}
                exec(compile((module / 'defaults.py').read_text(), 'defaults.py', 'exec'), values)
                for name in ('NAME', 'CHANNELS', 'ENTRIES'):
                    self.assertIn(name, values)
                self.assertTrue(('URL' in values) != ('URLS' in values), 'URL or URLS, not both')
                if 'URLS' in values:
                    self.assertIsInstance(values['URLS'], (tuple, list))


if __name__ == '__main__':
    unittest.main()
