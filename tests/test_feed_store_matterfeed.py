"""matterfeed keeps the posts it sent in the feed store (Modules.feedstore, #434)."""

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
import feedstore  # noqa: E402

FEED = """
    import feedutils
    def query(settings=None):
        return [[channel, feedutils.identified(text, link)] for channel, text, link in %r]
"""


def entry(number, mention='CVE-2026-1234', channel='news'):
    return (channel, f'Blog: [Post {number} about {mention}](https://blog.example/{number})',
            f'https://blog.example/{number}')


class StoreTests(MatterfeedTestCase):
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


if __name__ == '__main__':
    unittest.main()
