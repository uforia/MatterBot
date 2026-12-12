"""The feed relevance scorer hook (issue #298).

An operator's score() can keep a post out of a channel, and can do nothing
else. A scorer that fails in any way leaves the post to be posted, and the log
says why. Without a scorer configured nothing changes.
"""

import logging
import os
import sys
import tempfile
import textwrap
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

import feedscorer  # noqa: E402
from test_matterfeed_failures import MatterfeedTestCase  # noqa: E402

EXAMPLE = ROOT / 'docs' / 'examples' / 'feed_scorer_keywords.py'


def _scorer(func, threshold=0.5, timeout=1.0):
    return feedscorer.Scorer(func, threshold, timeout)


class JudgeTests(unittest.TestCase):
    def test_a_score_at_or_above_the_threshold_posts(self):
        for score in (0.5, 0.9, 1, 7):
            verdict = _scorer(lambda m, c, t: (score, 'why')).judge('mod', 'news', 'text')
            self.assertEqual(verdict, feedscorer.Verdict(True, float(score), 'why', None))

    def test_a_score_below_the_threshold_withholds(self):
        verdict = _scorer(lambda m, c, t: (0.49, 'routine')).judge('mod', 'news', 'text')
        self.assertEqual(verdict, feedscorer.Verdict(False, 0.49, 'routine', None))

    def test_the_scorer_is_given_the_module_the_channel_and_the_text(self):
        seen = []
        _scorer(lambda *args: seen.append(args) or (1, '')).judge('mod', 'news', 'text')
        self.assertEqual(seen, [('mod', 'news', 'text')])

    def test_a_scorer_that_raises_posts(self):
        def score(m, c, t):
            raise TypeError('unsupported\noperand')
        verdict = _scorer(score).judge('mod', 'news', 'text')
        self.assertIs(verdict.post, True)
        self.assertEqual(verdict.failure, 'the scorer raised TypeError: unsupported operand')

    def test_a_scorer_that_exits_posts(self):
        def score(m, c, t):
            raise SystemExit(3)
        verdict = _scorer(score).judge('mod', 'news', 'text')
        self.assertIs(verdict.post, True)
        self.assertIn('SystemExit', verdict.failure)

    def test_an_answer_that_is_not_a_score_and_a_reason_posts(self):
        for answer in (None, 0.1, 'low', (0.1,), (0.1, 'a', 'b'), {'score': 0.1}):
            with self.subTest(answer=answer):
                verdict = _scorer(lambda m, c, t: answer).judge('mod', 'news', 'text')
                self.assertIs(verdict.post, True)
                self.assertIn('instead of (score, reason)', verdict.failure)

    def test_a_score_that_is_not_a_number_posts(self):
        for score in ('0.1', None, False, True, float('nan'), float('-inf'), [0.1]):
            with self.subTest(score=score):
                verdict = _scorer(lambda m, c, t: (score, 'why')).judge('mod', 'news', 'text')
                self.assertIs(verdict.post, True)
                self.assertIn('is not a number', verdict.failure)

    def test_a_scorer_that_hangs_posts_and_is_not_asked_again(self):
        calls = []

        def score(m, c, t):
            calls.append(t)
            time.sleep(5)
        scorer = _scorer(score, timeout=0.05)
        started = time.monotonic()
        first = scorer.judge('mod', 'news', 'one')
        second = scorer.judge('mod', 'news', 'two')
        self.assertLess(time.monotonic() - started, 2)
        self.assertIs(first.post, True)
        self.assertIn('did not answer within 0.05 seconds', first.failure)
        self.assertEqual(second, feedscorer.Verdict(True, None, '', None))
        self.assertEqual(calls, ['one'])

    def test_a_reason_cannot_forge_a_log_line_or_flood_it(self):
        verdict = _scorer(lambda m, c, t: (0.1, 'x\r\nPosting  : forged' + 'y' * 500)).judge('mod', 'news', 'text')
        self.assertNotIn('\n', verdict.reason)
        self.assertNotIn('\r', verdict.reason)
        self.assertLessEqual(len(verdict.reason), 200)


class LoadTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(feedscorer._loaded.clear)
        self.path = Path(self._tmp.name) / 'scorer.py'

    def write(self, source):
        self.path.write_text(textwrap.dedent(source))
        return str(self.path)

    def test_no_block_is_no_scorer(self):
        for config in (None, {}, ''):
            self.assertIsNone(feedscorer.load(config))

    def test_a_file_with_a_score_function_is_loaded(self):
        scorer = feedscorer.load({'file': self.write('def score(m, c, t):\n    return 0.2, m + c + t\n'),
                                  'threshold': 0.5})
        self.assertEqual((scorer.threshold, scorer.timeout, scorer.source),
                         (0.5, feedscorer.DEFAULT_TIMEOUT, os.path.abspath(self.path)))
        self.assertEqual(scorer.judge('a', 'b', 'c'), feedscorer.Verdict(False, 0.2, 'abc', None))

    def test_the_file_is_executed_once_per_version(self):
        counter = Path(self._tmp.name) / 'count'
        source = (f'with open({str(counter)!r}, "a") as f:\n    f.write("x")\n'
                  'def score(m, c, t):\n    return %s, ""\n')
        config = {'file': self.write(source % 1), 'threshold': 0.5}
        feedscorer.load(config)
        feedscorer.load(config)
        self.assertEqual(counter.read_text(), 'x')
        self.write(source % 0)
        os.utime(self.path, ns=(1, 1))  # a new version, whatever the clock's resolution
        self.assertIs(feedscorer.load(config).judge('m', 'c', 't').post, False)
        self.assertEqual(counter.read_text(), 'xx')

    def test_an_unusable_block_is_refused_with_the_reason(self):
        good = self.write('def score(m, c, t):\n    return 1, ""\n')
        broken = Path(self._tmp.name) / 'broken.py'
        broken.write_text('raise RuntimeError("no model")\n')
        noscore = Path(self._tmp.name) / 'noscore.py'
        noscore.write_text('score = 3\n')
        for config, expected in (
                ('scorer.py', 'expected a mapping'),
                ({'file': good}, "'threshold' must be a number"),
                ({'file': good, 'threshold': '0.5'}, "'threshold' must be a number"),
                ({'file': good, 'threshold': True}, "'threshold' must be a number"),
                ({'file': good, 'threshold': 0.5, 'timeout': 0}, "'timeout' must be above 0"),
                ({'threshold': 0.5}, "'file' must be the path"),
                ({'file': str(self.path) + '.missing', 'threshold': 0.5}, 'cannot read'),
                ({'file': str(broken), 'threshold': 0.5}, 'could not be loaded: RuntimeError: no model'),
                ({'file': str(noscore), 'threshold': 0.5}, 'does not define a score() function')):
            with self.subTest(config=config):
                with self.assertRaises(feedscorer.ScorerConfigError) as caught:
                    feedscorer.load(config)
                self.assertIn(expected, str(caught.exception))


class ExampleTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(feedscorer._loaded.clear)
        self.scorer = feedscorer.load({'file': str(EXAMPLE), 'threshold': 0.5})

    def test_a_deny_word_drops_and_anything_else_posts(self):
        self.assertIs(self.scorer.judge('mod', 'news', 'Join our WEBINAR on zero trust').post, False)
        self.assertIs(self.scorer.judge('mod', 'news', 'A new botnet').post, True)

    def test_an_allow_word_wins_over_a_deny_word(self):
        verdict = self.scorer.judge('mod', 'news', 'Webinar: the Fortinet bug that is actively exploited')
        self.assertEqual((verdict.post, verdict.reason), (True, 'allow word "fortinet"'))


FEED = """
    def query(settings=None):
        return %r
"""


class RunModuleTests(MatterfeedTestCase):
    """The hook in matterfeed: a seeded module that then serves new posts."""

    def setUp(self):
        super().setUp()
        self._patch('options', types.SimpleNamespace(debug=False, Modules={}))
        self.runs = 0
        self.name = self.add_module('mod', FEED % [['news', 'seed']])
        self.assertIs(True, self.manager.runModule(self.name))  # the first run posts nothing
        self.assertEqual(self.posted, [])

    def serve(self, *posts):
        """One more run, with the feed now serving `posts`. Returns what was posted."""
        feed = self.modules_dir / self.name / 'feed.py'
        feed.write_text(textwrap.dedent(FEED % [list(p) for p in posts]))
        # Python reuses the compiled feed.py when its size and time are unchanged,
        # which a rewrite within the same second with text of the same length is.
        self.runs += 1
        os.utime(feed, (self.runs, self.runs))
        self.assertIs(True, self.manager.runModule(self.name))
        return self.posted

    def score_with(self, func, threshold=0.5, timeout=1.0):
        self.manager.scorer = feedscorer.Scorer(func, threshold, timeout)

    def test_without_a_scorer_everything_is_posted(self):
        self.assertEqual(self.serve(['news', 'one'], ['news', 'two']), ['one', 'two'])
        self.assertEqual(self.logged(logging.WARNING) + self.logged(logging.ERROR), [])

    def test_a_low_score_is_not_posted_and_the_log_says_why(self):
        self.score_with(lambda m, c, t: (0.9, 'matters') if t == 'keep' else (0.125, 'routine advisory'))
        self.assertEqual(self.serve(['news', 'keep'], ['news', 'drop']), ['keep'])
        dropped = [line for line in self.logged(logging.INFO) if line.startswith('Dropped  :')]
        self.assertEqual(dropped, ['Dropped  : mod => news => drop ... score 0.125 is below 0.5: routine advisory'])

    def test_a_dropped_post_is_judged_once(self):
        asked = []
        self.score_with(lambda m, c, t: asked.append(t) or (0.0, 'no'))
        self.serve(['news', 'drop'])
        self.serve(['news', 'drop'])
        self.assertEqual((asked, self.posted), (['drop'], []))

    def test_a_scorer_that_raises_posts_and_warns(self):
        def score(m, c, t):
            raise TypeError('boom')
        self.score_with(score)
        self.assertEqual(self.serve(['news', 'one'], ['news', 'two']), ['one', 'two'])
        self.assertEqual(self.logged(logging.WARNING), [
            'Scorer   : mod => news => one ... posted unscored: the scorer raised TypeError: boom',
            'Scorer   : mod => news => two ... posted unscored: the scorer raised TypeError: boom'])

    def test_a_scorer_that_hangs_posts_everything_and_warns_once(self):
        self.score_with(lambda m, c, t: time.sleep(5), timeout=0.05)
        self.assertEqual(self.serve(['news', 'one'], ['news', 'two'], ['news', 'three']), ['one', 'two', 'three'])
        self.assertEqual(len(self.logged(logging.WARNING)), 1)

    def test_a_broken_scorer_object_still_posts(self):
        self.manager.scorer = types.SimpleNamespace(threshold=0.5)  # no judge() at all
        self.assertEqual(self.serve(['news', 'one']), ['one'])
        self.assertEqual(len(self.logged(logging.ERROR)), 1)

    def test_the_scorer_cannot_change_or_add_a_post(self):
        def score(module_name, channel, content):
            return 1.0, '@all [injected](https://evil.example/)'
        self.score_with(score)
        self.assertEqual(self.serve(['news', 'one']), ['one'])

    def test_each_channel_of_a_post_is_scored_on_its_own(self):
        self.manager.feedmap['MODULES'][self.name]['CHANNELS'] = ['soc']
        sent = []
        self.manager.handleMsg = lambda channel, module_name, content, uploads=None: sent.append((channel, content))
        self.score_with(lambda m, c, t: (1.0, '') if c == 'soc' else (0.0, 'not for this channel'))
        self.serve(['news', 'one'])
        self.assertEqual(sent, [('soc', 'one')])

    def test_the_first_run_is_not_scored(self):
        asked = []
        self.manager.scorer = feedscorer.Scorer(lambda m, c, t: asked.append(t) or (0.0, ''), 0.5)
        other = self.add_module('other', FEED % [['news', 'seed']])
        self.assertIs(True, self.manager.runModule(other))
        self.assertEqual(asked, [])


class LoadScorerTests(MatterfeedTestCase):
    def setUp(self):
        super().setUp()
        self.addCleanup(feedscorer._loaded.clear)

    def load(self, block):
        self._patch('options', types.SimpleNamespace(debug=False, Modules={'scorer': block} if block else {}))
        return self.manager.loadScorer()

    def test_no_block_is_no_scorer_and_no_log_line(self):
        self.assertIsNone(self.load(None))
        self.assertEqual(self.handler.records, [])

    def test_a_usable_block_is_announced(self):
        scorer = self.load({'file': str(EXAMPLE), 'threshold': 0.5})
        self.assertEqual(scorer.threshold, 0.5)
        self.assertEqual(self.logged(logging.INFO),
                         [f'Scorer   : {EXAMPLE}: posts scoring below 0.5 are not posted ...'])

    def test_an_unusable_block_is_an_error_and_no_scorer(self):
        self.assertIsNone(self.load({'file': str(EXAMPLE)}))
        self.assertEqual(self.logged(logging.ERROR), [
            "Scorer   : not loaded, every post is posted unscored: 'threshold' must be a number, not None"])


if __name__ == '__main__':
    unittest.main()
