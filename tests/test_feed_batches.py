"""Modules.batch_posts: several new entries of one source in one cycle are one post."""

import logging
import os
import sys
import textwrap
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_matterfeed_failures import MatterfeedTestCase  # noqa: E402

if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))
import matterfeed  # noqa: E402

FEED = """
    import feedutils
    def query(settings=None):
        return [[channel, feedutils.identified(text, link) if link else text] for channel, text, link in %r]
"""


def entry(number, channel='news', description=True):
    text = f'Blog: [Post {number}](https://blog.example/{number})'
    if description:
        text += f'\n>What post {number} is about.\n'
    return (channel, text, f'https://blog.example/{number}')


class HelperTests(unittest.TestCase):
    def test_the_setting(self):
        self.assertEqual([matterfeed.batch_minimum(v) for v in (None, False, 0, 'yes', 1.5, -3)], [0] * 6)
        self.assertEqual([matterfeed.batch_minimum(v) for v in (True, 1, 2, 5)], [2, 2, 2, 5])

    def test_a_line_is_the_first_line_without_the_source(self):
        self.assertEqual(matterfeed.batch_line('Blog', entry(1)[1]), '[Post 1](https://blog.example/1)')
        self.assertEqual(matterfeed.batch_line('Sploitus Exploits', 'Sploitus Exploits: [CVE-2026-1](https://x.example) - CVSS `9.4`'),
                         '[CVE-2026-1](https://x.example) - CVSS `9.4`')
        # A post that does not open with the source's name keeps its whole first line.
        self.assertEqual(matterfeed.batch_line('Blog', 'Other: [x](https://x.example)'), 'Other: [x](https://x.example)')

    def test_a_table_or_a_post_of_several_paragraphs_is_no_line(self):
        self.assertIsNone(matterfeed.batch_line('Leaks', '**Leaks Update**\n\n| a | b |\n|:-|:-|\n| 1 | 2 |'))
        self.assertIsNone(matterfeed.batch_line('Leaks', '| a | b |\n|:-|:-|'))
        self.assertIsNone(matterfeed.batch_line('Blog', 'Blog: [x](https://x.example)\nA second paragraph.'))
        self.assertIsNone(matterfeed.batch_line('Blog', ''))

    def test_the_post(self):
        self.assertEqual(matterfeed.batch_text('Blog', [entry(1)[1], entry(2, description=False)[1]]),
                         '**Blog**: 2 new\n- [Post 1](https://blog.example/1)\n- [Post 2](https://blog.example/2)')


class RunModuleTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.name = self.add_module('blog', FEED % [entry(0)])
        self.manager.feedmap['MODULES'][self.name]['NAME'] = 'Blog'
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

    def test_off_by_default_every_entry_is_its_own_post(self):
        self.configure()
        self.serve([entry(0)])                                   # the first run posts nothing
        self.assertEqual(self.serve([entry(0), entry(1), entry(2)]), [entry(1)[1], entry(2)[1]])

    def test_two_new_entries_are_one_post(self):
        self.configure(batch_posts=True)
        self.serve([entry(0)])
        self.assertEqual(self.serve([entry(0), entry(1), entry(2), entry(3)]), [
            '**Blog**: 3 new\n- [Post 1](https://blog.example/1)\n- [Post 2](https://blog.example/2)\n'
            '- [Post 3](https://blog.example/3)'])

    def test_one_new_entry_is_posted_as_it_always_was(self):
        self.configure(batch_posts=True)
        self.serve([entry(0)])
        self.assertEqual(self.serve([entry(0), entry(1)]), [entry(1)[1]])

    def test_a_batch_is_not_posted_again(self):
        self.configure(batch_posts=True)
        self.serve([entry(0)])
        self.serve([entry(0), entry(1), entry(2)])
        self.assertEqual(self.serve([entry(0), entry(1), entry(2)]), [])
        # ...and one more new entry later is a post of its own.
        self.assertEqual(self.serve([entry(1), entry(2), entry(3)]), [entry(3)[1]])

    def test_the_number_says_from_how_many(self):
        self.configure(batch_posts=3)
        self.serve([entry(0)])
        self.assertEqual(self.serve([entry(0), entry(1), entry(2)]), [entry(1)[1], entry(2)[1]])
        self.assertEqual(len(self.serve([entry(3), entry(4), entry(5)])), 1)

    def test_each_channel_has_its_own_batch(self):
        self.configure(batch_posts=True)
        self.serve([entry(0)])
        posts = self.serve([entry(1), entry(2), entry(3, channel='cti')])
        self.assertEqual(posts, ['**Blog**: 2 new\n- [Post 1](https://blog.example/1)\n- [Post 2](https://blog.example/2)',
                                 entry(3)[1]])

    def test_a_post_that_is_no_line_stays_a_post_of_its_own(self):
        table = ('news', '**Blog Update**\n\n| a | b |\n|:-|:-|\n| 1 | 2 |', '')
        self.configure(batch_posts=True)
        self.serve([entry(0)])
        posts = self.serve([entry(1), table, entry(2)])
        self.assertEqual(posts, [table[1], '**Blog**: 2 new\n- [Post 1](https://blog.example/1)\n- [Post 2](https://blog.example/2)'])

    def test_a_batch_mattermost_did_not_take_is_tried_again(self):
        self.configure(batch_posts=True)
        self.serve([entry(0)])
        taking = self.manager.handleMsg
        self.manager.handleMsg = lambda *args, **kwargs: False
        self.assertEqual(self.serve([entry(1), entry(2)], expect=False), [])
        self.assertIn('could not send 2 post(s)', ' '.join(self.logged(logging.ERROR)))
        self.manager.handleMsg = taking
        self.assertEqual(len(self.serve([entry(1), entry(2)])), 1)

    def test_a_first_run_posts_nothing_with_batches_on(self):
        self.configure(batch_posts=True)
        self.assertEqual(self.serve([entry(0), entry(1), entry(2)]), [])
        self.assertEqual(self.serve([entry(0), entry(1), entry(2)]), [])


if __name__ == '__main__':
    unittest.main()
