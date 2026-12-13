"""An `@` from a feed notifies nobody; a module's own feedutils.mention() does."""

import logging
import os
import sys
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_matterfeed_failures import MatterfeedTestCase  # noqa: E402

sys.path.insert(0, str(ROOT / 'modules'))
import feedutils  # noqa: E402
sys.path.remove(str(ROOT / 'modules'))

ZWSP = '​'


class RenderTests(unittest.TestCase):
    def test_a_mention_from_a_feed_is_made_harmless(self):
        for name in ('channel', 'all', 'here', 'alice', 'Alice.B_2'):
            self.assertEqual(feedutils.render_mentions(f'Blog: [@{name} read this](https://x.example/)'),
                             f'Blog: [@{ZWSP}{name} read this](https://x.example/)')

    def test_wherever_it_stands(self):
        self.assertEqual(feedutils.render_mentions('@here\n>@all (@channel) "@bob"'),
                         f'@{ZWSP}here\n>@{ZWSP}all (@{ZWSP}channel) "@{ZWSP}bob"')

    def test_addresses_and_links_are_left_alone(self):
        for text in ('mail soc@example.com', '[post](https://medium.com/@rst_cloud/feed/)',
                     'https://infosec.exchange/@troyhunt', 'a @ b', 'price @ 5', 'trailing @'):
            self.assertEqual(feedutils.render_mentions(text), text)

    def test_a_modules_own_mention_works(self):
        self.assertEqual(feedutils.render_mentions(f"{feedutils.mention('all')} Keyword `acme` was found"),
                         '@all Keyword `acme` was found')
        self.assertEqual(feedutils.render_mentions(f"cc {feedutils.mention('@soc.lead')}"), 'cc @soc.lead')

    def test_a_feed_cannot_write_a_marker(self):
        # The two characters around a marker, with a made-up value and with none.
        for forged in ('0000000000000000:all hi', 'all hi', ':all hi'):
            rendered = feedutils.render_mentions(forged)
            self.assertNotIn('@', rendered)
            self.assertNotIn('', rendered)
            self.assertNotIn('', rendered)

    def test_only_a_name_can_be_mentioned(self):
        for name in ('', 'all here', 'a\nb', '[x](y)', 'x' * 65):
            with self.assertRaises(ValueError):
                feedutils.mention(name)


FEED = """
    import feedutils
    def query(settings=None):
        return [["news", %s]]
"""


class RunModuleTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.name = self.add_module('mod', FEED % "'seed'")
        self.assertIs(True, self.manager.runModule(self.name))  # the first run posts nothing
        self.runs = 0

    def serve(self, expression):
        feed = self.modules_dir / self.name / 'feed.py'
        feed.write_text(textwrap.dedent(FEED % expression))
        self.runs += 1
        os.utime(feed, (self.runs, self.runs))
        self.assertIs(True, self.manager.runModule(self.name))
        return self.posted

    def test_a_feeds_mention_is_posted_harmless(self):
        self.assertEqual(self.serve("'Blog: [@channel sale](https://x.example/)'"),
                         [f'Blog: [@{ZWSP}channel sale](https://x.example/)'])

    def test_a_modules_own_mention_is_posted_as_one(self):
        self.assertEqual(self.serve("feedutils.mention('all') + ' Keyword `acme` was found in a Blog: @here'"),
                         [f'@all Keyword `acme` was found in a Blog: @{ZWSP}here'])

    def test_a_post_is_posted_once(self):
        # The marker differs from one process to the next; the history must know the post by what was posted.
        expression = "feedutils.mention('all') + ' Keyword `acme` was found'"
        self.serve(expression)
        self.serve(expression + " ")       # the file changes, the post does not
        self.assertEqual(self.posted, ['@all Keyword `acme` was found'])

    def test_text_that_starts_with_a_plain_at_is_still_not_posted(self):
        self.assertEqual(self.serve("'@qualys sw'"), [])
        self.assertEqual(self.logged(logging.ERROR), [])


class RansomlookTests(unittest.TestCase):
    def test_the_keyword_alert_uses_the_helper(self):
        source = (ROOT / 'modules' / 'ransomlook' / 'feed.py').read_text()
        self.assertIn("feedutils.mention('all')", source)
        self.assertNotIn('f"@all', source)


if __name__ == '__main__':
    unittest.main()
