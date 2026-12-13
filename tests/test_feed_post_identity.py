"""An entry is known by its link as well as its text, so that an edited entry need not be posted again."""

import logging
import os
import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_matterfeed_failures import MatterfeedTestCase  # noqa: E402

if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))
import feedhistory  # noqa: E402

LINK = 'https://blog.example/one'
FIRST = ['news', 'Blog: [One](https://blog.example/one)\n>Frist version.\n', []]
EDITED = ['news', 'Blog: [One](https://blog.example/one)\n>First version.\n', []]


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, 'mod.cache')

    def history(self):
        history = feedhistory.PostHistory(self.path, 'mod')
        self.addCleanup(history.close)
        return history

    def test_by_text_an_edited_entry_is_new(self):
        history = self.history()
        history.record(FIRST, identity=LINK)
        self.assertTrue(history.seen(FIRST, identity=LINK))
        self.assertFalse(history.seen(EDITED, identity=LINK))

    def test_by_identity_an_edited_entry_is_the_same_one(self):
        history = self.history()
        history.record(FIRST, identity=LINK)
        self.assertTrue(history.seen(EDITED, identity=LINK, by_identity=True))
        self.assertFalse(history.seen(['news', 'Blog: [Two](https://blog.example/two)', []],
                                      identity='https://blog.example/two', by_identity=True))

    def test_the_same_entry_in_another_channel_is_another_post(self):
        history = self.history()
        history.record(FIRST, identity=LINK)
        self.assertFalse(history.seen(['cti'] + EDITED[1:], identity=LINK, by_identity=True))

    def test_a_post_without_an_identity_is_known_by_its_text_under_either_setting(self):
        history = self.history()
        history.record(FIRST)
        self.assertTrue(history.seen(FIRST, by_identity=True))
        self.assertFalse(history.seen(EDITED, by_identity=True))

    def test_a_post_recorded_before_identities_existed_gets_one_when_it_is_seen(self):
        history = self.history()
        history.record(FIRST)                                   # the old way: text only
        self.assertFalse(history.seen(EDITED, identity=LINK, by_identity=True))
        self.assertTrue(history.seen(FIRST, identity=LINK))     # the feed still serves it: noted
        self.assertTrue(history.seen(EDITED, identity=LINK, by_identity=True))

    def test_nothing_is_written_when_the_run_may_not_write(self):
        history = self.history()
        history.record(FIRST)
        self.assertTrue(history.seen(FIRST, refresh=False, identity=LINK))
        self.assertFalse(history.seen(EDITED, identity=LINK, by_identity=True))

    def test_an_identity_is_forgotten_with_the_rest(self):
        history = self.history()
        history.record(FIRST, identity=LINK)
        key = feedhistory.identity_key('news', LINK)
        self.assertTrue(key.startswith('post:'))       # the retention sweep goes by this
        self.assertIsInstance(history._db[key], float)


FEED = """
    import feedutils
    def query(settings=None):
        return [["news", feedutils.identified(%r, "https://blog.example/one")]]
"""


class RunModuleTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.name = self.add_module('mod', FEED % 'seed')
        self.runs = 0

    def configure(self, **modules):
        self._patch('options', types.SimpleNamespace(debug=False, Modules=modules))

    def serve(self, text):
        feed = self.modules_dir / self.name / 'feed.py'
        feed.write_text(textwrap.dedent(FEED % text))
        self.runs += 1
        os.utime(feed, (self.runs, self.runs))
        self.assertIs(True, self.manager.runModule(self.name))
        return self.posted

    def test_by_default_an_edited_entry_is_posted_again(self):
        self.configure()
        self.serve('seed')                      # the first run posts nothing
        self.assertEqual(self.serve('Blog: One, frist version'), ['Blog: One, frist version'])
        self.assertEqual(self.serve('Blog: One, first version'), ['Blog: One, frist version', 'Blog: One, first version'])

    def test_with_ignore_it_is_not(self):
        self.configure(edited_posts='ignore')
        self.serve('seed')
        self.assertEqual(self.serve('Blog: One, edited'), [])       # the seeded entry, edited
        self.assertEqual(self.logged(logging.ERROR), [])

    def test_ignore_can_be_turned_on_later(self):
        self.configure()
        self.serve('seed')
        self.serve('Blog: One')
        self.configure(edited_posts='ignore')
        self.assertEqual(self.serve('Blog: One, edited'), ['Blog: One'])

    def test_a_setting_that_is_neither_word_reposts(self):
        self.configure(edited_posts='sometimes')
        self.serve('seed')
        self.assertEqual(self.serve('Blog: One'), ['Blog: One'])


class RssQueryTests(unittest.TestCase):
    def test_an_rss_post_says_which_entry_it_is(self):
        sys.path.insert(0, str(ROOT / 'modules'))
        try:
            import feedutils
        finally:
            sys.path.remove(str(ROOT / 'modules'))
        post = feedutils.rss_post('Blog', {'title': 'One', 'link': '/one'}, base='https://blog.example/feed/')
        self.assertEqual(post, 'Blog: [One](https://blog.example/one)')
        self.assertEqual(post.identity, 'https://blog.example/one')
        self.assertIsNone(getattr('a plain string', 'identity', None))


if __name__ == '__main__':
    unittest.main()
