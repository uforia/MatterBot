"""feedutils.grouped(): several new entries of one group (a CVE) in one cycle are one post."""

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
        return [['news', feedutils.grouped(text, group, line, heading=rest[0] if rest else None) if group else text]
                for text, group, line, *rest in %r]
"""


def exploit(number, cve='CVE-2026-1'):
    link = f'https://sploitus.example/{number}'
    return (f'Sploitus: [Exploit {number}]({link}) - `{cve}`', cve, f'[owner/repo{number}]({link})')


def plain(number):
    return (f'Sploitus: [lab {number}](https://sploitus.example/lab{number})', None, None)


def group(*numbers, cve='CVE-2026-1'):
    return (f'**Sploitus**: {len(numbers)} new for `{cve}`\n'
            + '\n'.join(f'- [owner/repo{n}](https://sploitus.example/{n})' for n in numbers))


class HelperTests(unittest.TestCase):
    def test_the_post_of_a_group(self):
        self.assertEqual(matterfeed.group_text('S', 'CVE-1', ['a', 'b']), '**S**: 2 new for `CVE-1`\n- a\n- b')
        # A group cannot close its code span.
        self.assertEqual(matterfeed.group_text('S', 'x`y', ['a']), '**S**: 1 new for `xy`\n- a')

    def test_a_heading_names_the_group_on_one_line(self):
        self.assertEqual(matterfeed.group_text('S', 'CVE-1', ['a', 'b'], '`CVE-1` - CVSS `9.8`,\nKEV'),
                         '**S**: 2 new for `CVE-1` - CVSS `9.8`, KEV\n- a\n- b')

    def test_the_first_entrys_heading_is_the_groups(self):
        entries = [(['news', text, []], None, cve, line, heading) for text, cve, line, heading in
                   (exploit(1) + ('first',), exploit(2) + ('second',))]
        [(text, _)] = matterfeed.group_posts('Sploitus', entries)
        self.assertTrue(text.startswith('**Sploitus**: 2 new for first\n'))

    def test_a_group_stands_where_its_first_entry_stood(self):
        entries = [(['news', text, []], None, cve, line) for text, cve, line in
                   (exploit(1), plain(2), exploit(3, 'CVE-2026-2'), exploit(4))]
        posts = matterfeed.group_posts('Sploitus', entries)
        self.assertEqual([text for text, _ in posts], [group(1, 4), plain(2)[0], exploit(3, 'CVE-2026-2')[0]])
        self.assertEqual([len(members) for _, members in posts], [2, 1, 1])


class RunModuleTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.name = self.add_module('sploitus', FEED % [plain(0)])
        self.manager.feedmap['MODULES'][self.name]['NAME'] = 'Sploitus'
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

    def test_new_exploits_for_one_cve_are_one_post(self):
        self.configure()
        self.serve([plain(0)])                                   # the first run posts nothing
        posts = self.serve([plain(0), exploit(1), exploit(2), exploit(3, 'CVE-2026-2'), plain(4)])
        # An entry that is no group's is posted at once; the others after the feed was read.
        self.assertEqual(posts, [plain(4)[0], group(1, 2), exploit(3, 'CVE-2026-2')[0]])

    def test_what_was_posted_is_not_posted_again_and_a_later_exploit_is_its_own_post(self):
        self.configure()
        self.serve([plain(0)])
        self.serve([exploit(1), exploit(2), plain(0)])
        self.assertEqual(self.serve([exploit(1), exploit(2), exploit(3), plain(0)]), [exploit(3)[0]])
        self.assertEqual(self.serve([exploit(1), exploit(2), exploit(3), exploit(4), exploit(5)]), [group(4, 5)])
        # The feed moves on, old entries drop out of it: nothing is new, nothing is posted.
        self.assertEqual(self.serve([exploit(3), exploit(4), exploit(5)]), [])

    def test_batches_on_still_make_one_post_of_the_whole_batch(self):
        self.configure(batch_posts=True)
        self.serve([plain(0)])
        self.assertEqual(self.serve([exploit(1), exploit(2), plain(3)]), [
            '**Sploitus**: 3 new\n'
            '- [Exploit 1](https://sploitus.example/1) - `CVE-2026-1`\n'
            '- [Exploit 2](https://sploitus.example/2) - `CVE-2026-1`\n'
            '- [lab 3](https://sploitus.example/lab3)'])

    def test_fewer_than_a_batch_are_still_grouped(self):
        self.configure(batch_posts=5)
        self.serve([plain(0)])
        self.assertEqual(self.serve([exploit(1), exploit(2), plain(3)]), [group(1, 2), plain(3)[0]])

    def test_a_mention_in_a_line_notifies_nobody(self):
        self.configure()
        self.serve([plain(0)])
        loud = ('Sploitus: [x](https://sploitus.example/9) - `CVE-2026-1`', 'CVE-2026-1', '[@channel](https://sploitus.example/9)')
        [post] = self.serve([loud, exploit(1)])
        self.assertNotIn('[@channel]', post)
        self.assertIn('[@​channel]', post)

    def test_a_heading_says_once_what_the_entries_share(self):
        self.configure()
        self.serve([plain(0)])
        heading = '`CVE-2026-1` - CVSS `9.8`, EPSS `99.99%`, KEV `2026-12-09` (ransomware)'
        posts = self.serve([exploit(1) + (heading,), exploit(2) + (heading,)])
        self.assertEqual(posts, [group(1, 2).replace('for `CVE-2026-1`', f'for {heading}')])

    def test_a_mention_in_a_heading_notifies_nobody(self):
        self.configure()
        self.serve([plain(0)])
        [post] = self.serve([exploit(1) + ('@all look',), exploit(2) + ('@all look',)])
        self.assertTrue(post.startswith('**Sploitus**: 2 new for @\u200ball look\n'))

    def test_a_group_mattermost_did_not_take_is_tried_again(self):
        self.configure()
        self.serve([plain(0)])
        taking = self.manager.handleMsg
        self.manager.handleMsg = lambda *args, **kwargs: False
        self.assertEqual(self.serve([exploit(1), exploit(2)], expect=False), [])
        self.manager.handleMsg = taking
        self.assertEqual(self.serve([exploit(1), exploit(2)]), [group(1, 2)])

    def test_a_first_run_posts_nothing(self):
        self.configure()
        self.assertEqual(self.serve([exploit(1), exploit(2)]), [])
        self.assertEqual(self.serve([exploit(1), exploit(2)]), [])


if __name__ == '__main__':
    unittest.main()
