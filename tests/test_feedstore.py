"""The feed store: the posts matterfeed sent, searchable by CVE and ATT&CK technique (#434), and by what their articles published (#437)."""

import os
import sqlite3
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import feedstore  # noqa: E402

DAY = 86400
NOW = 1_800_000_000.0


def post(title, link='https://blog.example/a', body=''):
    text = f'Blog: [{title}]({link})'
    if body:
        text += f'\n>{body}\n'
    return text, link


class MentionTests(unittest.TestCase):
    def test_cves_are_normalised(self):
        self.assertEqual(feedstore.mentions('Patch cve-2026-1234 and CVE-2025-12345678 now'),
                         {'CVE-2026-1234', 'CVE-2025-12345678'})

    def test_a_sub_technique_also_mentions_its_technique(self):
        self.assertEqual(feedstore.mentions('Seen: T1059.001, then T1105.'),
                         {'T1059', 'T1059.001', 'T1105'})

    def test_lower_case_and_longer_numbers_are_not_techniques(self):
        self.assertEqual(feedstore.mentions('t1059 and T10590 and XT1059 and T1059a'), set())

    def test_a_cve_has_four_digits_at_least(self):
        self.assertEqual(feedstore.mentions('CVE-2026-123 and CVE-26-1234'), set())

    def test_a_link_counts(self):
        self.assertEqual(feedstore.mentions('[advisory](https://nvd.example/vuln/detail/CVE-2026-1234)'),
                         {'CVE-2026-1234'})
        self.assertEqual(feedstore.mentions('[a](https://attack.example/techniques/T1059/001/)'),
                         {'T1059'})

    def test_nothing(self):
        self.assertEqual(feedstore.mentions(''), set())
        self.assertEqual(feedstore.mentions(None), set())


class LinkTests(unittest.TestCase):
    def test_the_identity_feedutils_gave_the_post_comes_first(self):
        self.assertEqual(feedstore.link_of('Blog: [a](https://other.example)', 'https://blog.example/a'),
                         'https://blog.example/a')

    def test_otherwise_the_first_markdown_link_then_a_bare_url(self):
        self.assertEqual(feedstore.link_of('X: [a](https://a.example/1) [b](https://b.example)', 'id-42'),
                         'https://a.example/1')
        self.assertEqual(feedstore.link_of('see https://a.example/x for more'), 'https://a.example/x')
        self.assertIsNone(feedstore.link_of('no link here'))


class LogsInTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def defaults(self, text):
        (self.dir / 'defaults.py').write_text(text)
        return feedstore.logs_in(self.dir)

    def test_declared(self):
        self.assertTrue(self.defaults('NAME = "x"\nLOGS_IN = True\n'))

    def test_not_declared_or_declared_false(self):
        self.assertFalse(self.defaults('NAME = "x"\n'))
        self.assertFalse(self.defaults('LOGS_IN = False\n'))
        self.assertFalse(feedstore.logs_in(self.dir / 'missing'))

    def test_settings_py_cannot_turn_it_off(self):
        (self.dir / 'settings.py').write_text('LOGS_IN = False\n')
        self.assertTrue(self.defaults('LOGS_IN = True\n'))

    def test_a_module_with_only_a_settings_py_is_read_from_it(self):
        (self.dir / 'settings.py').write_text('LOGS_IN = True\n')
        self.assertTrue(feedstore.logs_in(self.dir))

    def test_a_defaults_py_that_cannot_be_parsed_counts_as_logging_in(self):
        self.assertTrue(self.defaults('NAME = (\n'))

    def test_the_shipped_modules_that_log_in(self):
        found = {d.name for d in (ROOT / 'modules').iterdir() if d.is_dir() and feedstore.logs_in(d)}
        self.assertEqual(found, {'opencve', 'phishingcatcher', 'ransomleak', 'variot', 'wikijs'})


class SettingsTests(unittest.TestCase):
    def test_off_unless_named(self):
        self.assertIsNone(feedstore.settings(None)[0])
        self.assertIsNone(feedstore.settings({})[0])
        self.assertIsNone(feedstore.settings({'feedstore': ''})[0])

    def test_values(self):
        self.assertEqual(feedstore.settings({'feedstore': 'f.db', 'feedstore_days': '30',
                                             'feedstore_private': ['wikijs'], 'feedstore_articles': ['dfirreport']}),
                         ('f.db', 30, frozenset({'wikijs'}), frozenset({'dfirreport'})))
        chosen = feedstore.settings({'feedstore': 'f.db', 'feedstore_private': 'wikijs', 'feedstore_articles': 'talos'})
        self.assertEqual((chosen.private, chosen.articles), (frozenset({'wikijs'}), frozenset({'talos'})))
        self.assertEqual(feedstore.settings({}).articles, frozenset())

    def test_a_bad_number_of_days_is_the_default(self):
        for days in ('soon', 0, -5, None):
            self.assertEqual(feedstore.settings({'feedstore': 'f.db', 'feedstore_days': days})[1],
                             feedstore.DEFAULT_DAYS)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = str(Path(self._tmp.name) / 'posts.db')

    def record(self, posts, module='blog', at=NOW, days=365):
        return feedstore.record(self.path, module, posts, days, now=at)

    def search(self, value, at=NOW, days=365, limit=10):
        return feedstore.search(value, limit=limit, now=at, path=self.path, days=days)

    def test_a_post_is_found_by_what_it_mentions(self):
        self.assertEqual(self.record([post('CVE-2026-1234 exploited', body='Uses T1190.')]), 1)
        posts, total = self.search('CVE-2026-1234')
        self.assertEqual(total, 1)
        self.assertEqual(posts, [{'module': 'blog', 'ts': NOW, 'link': 'https://blog.example/a',
                                  'text': 'Blog: [CVE-2026-1234 exploited](https://blog.example/a)\n>Uses T1190.\n',
                                  'origin': 'post'}])
        self.assertEqual(self.search('T1190')[1], 1)
        self.assertEqual(self.search('CVE-2026-9999'), ([], 0))

    def test_a_technique_finds_its_sub_techniques_but_not_the_other_way(self):
        self.record([post('PowerShell loader', body='T1059.001')])
        self.assertEqual(self.search('T1059')[1], 1)
        self.assertEqual(self.search('T1059.001')[1], 1)
        self.record([post('Scripting in general T1059', link='https://blog.example/b')], at=NOW + 1)
        self.assertEqual(self.search('T1059.001')[1], 1)

    def test_a_post_that_mentions_nothing_is_not_kept(self):
        self.assertEqual(self.record([post('Quarterly report')]), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_the_same_post_keeps_the_time_it_was_first_sent(self):
        self.record([post('CVE-2026-1234')], at=NOW - 10 * DAY)
        # Again, and to a second channel in the same run: one post.
        self.assertEqual(self.record([post('CVE-2026-1234'), post('CVE-2026-1234')]), 0)
        posts, total = self.search('CVE-2026-1234')
        self.assertEqual((total, posts[0]['ts']), (1, NOW - 10 * DAY))

    def test_another_module_with_the_same_text_is_another_post(self):
        self.record([post('CVE-2026-1234')], module='blog')
        self.record([post('CVE-2026-1234')], module='mirror', at=NOW + 1)
        self.assertEqual([p['module'] for p in self.search('CVE-2026-1234')[0]], ['mirror', 'blog'])

    def test_newest_first_and_the_total_past_the_limit(self):
        for day in range(5):
            self.record([post(f'CVE-2026-1234 part {day}', link=f'https://blog.example/{day}')],
                        at=NOW - (5 - day) * DAY)
        posts, total = self.search('CVE-2026-1234', limit=2)
        self.assertEqual(total, 5)
        self.assertEqual([p['link'] for p in posts], ['https://blog.example/4', 'https://blog.example/3'])

    def test_a_write_deletes_what_is_older_than_the_retention(self):
        self.record([post('CVE-2026-1 old one', body='CVE-2026-1111')], at=NOW - 40 * DAY, days=30)
        self.assertEqual(self.search('CVE-2026-1111', at=NOW - 40 * DAY, days=30)[1], 1)
        self.record([post('CVE-2026-2222 new one', link='https://blog.example/b')], days=30)
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        self.assertEqual(db.execute('SELECT COUNT(*) FROM posts').fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM mentions WHERE value = 'CVE-2026-1111'").fetchone()[0], 0)

    def test_search_leaves_out_what_is_past_the_retention_before_it_is_deleted(self):
        self.record([post('CVE-2026-1111')], at=NOW - 40 * DAY)
        self.assertEqual(self.search('CVE-2026-1111', days=30), ([], 0))
        self.assertEqual(self.search('CVE-2026-1111', days=365)[1], 1)

    def test_the_file_is_only_for_its_owner(self):
        self.record([post('CVE-2026-1234')])
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_failed_write_keeps_nothing(self):
        self.record([post('CVE-2026-1234')])
        db = sqlite3.connect(self.path)
        db.execute('CREATE TRIGGER refuse BEFORE INSERT ON mentions '
                   "WHEN NEW.value = 'CVE-2026-6666' BEGIN SELECT RAISE(ABORT, 'no'); END")
        db.commit()
        db.close()
        with self.assertRaises(sqlite3.IntegrityError):
            self.record([post('CVE-2026-5555', link='https://blog.example/5'),
                         post('CVE-2026-6666', link='https://blog.example/6')], at=NOW + 1)
        self.assertEqual(self.search('CVE-2026-5555'), ([], 0))
        self.assertEqual(self.search('CVE-2026-1234')[1], 1)

    def test_switched_off_or_not_there_yet(self):
        with self.assertRaises(feedstore.Unavailable) as raised:
            feedstore.search('CVE-2026-1234', path='', days=365)
        self.assertEqual(raised.exception.reason, 'off')
        with self.assertRaises(feedstore.Unavailable) as raised:
            self.search('CVE-2026-1234')
        self.assertEqual(raised.exception.reason, 'empty')
        # A reader never creates the file in matterfeed's place.
        self.assertFalse(os.path.exists(self.path))

    def test_a_file_that_is_not_a_database_is_unreadable(self):
        Path(self.path).write_text('not a database, ' * 100)
        with self.assertRaises(feedstore.Unavailable) as raised:
            self.search('CVE-2026-1234')
        self.assertEqual(raised.exception.reason, 'unreadable')

    def test_an_empty_file_has_no_posts(self):
        open(self.path, 'w').close()
        self.assertEqual(self.search('CVE-2026-1234'), ([], 0))

    def test_configure_points_search_at_the_store(self):
        saved = dict(feedstore._configured)
        self.addCleanup(feedstore._configured.update, saved)
        self.record([post('CVE-2026-1234')], at=time.time() - DAY)
        feedstore.configure({'feedstore': self.path, 'feedstore_days': 30})
        self.assertEqual(feedstore.configured_days(), 30)
        self.assertEqual(feedstore.search('CVE-2026-1234')[1], 1)
        feedstore.configure({})
        with self.assertRaises(feedstore.Unavailable):
            feedstore.search('CVE-2026-1234')



class ArticleTests(unittest.TestCase):
    """The articles of the modules in Modules.feedstore_articles (#437)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = str(Path(self._tmp.name) / 'posts.db')

    def record(self, posts, at=NOW, days=365, articles=True):
        return feedstore.record(self.path, 'blog', posts, days, now=at, articles=articles)

    def search(self, value, at=NOW):
        posts, total = feedstore.search(value, now=at, path=self.path, days=365)
        return [(p['link'], p['origin']) for p in posts], total

    def due(self, at=NOW):
        return feedstore.due_articles(self.path, 10, now=at)

    def count(self, table):
        db = sqlite3.connect(self.path)
        try:
            return db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
        finally:
            db.close()

    def test_a_post_without_mentions_is_kept_for_its_article(self):
        self.assertEqual(self.record([post('A new loader', link='https://blog.example/1')]), 1)
        self.assertEqual(self.due(), [(1, 'https://blog.example/1')])

    def test_not_without_the_setting_or_a_web_link(self):
        self.assertEqual(self.record([post('A new loader')], articles=False), 0)
        self.assertEqual(self.record([('Blog: no link at all', None), ('Blog: x', 'ftp://blog.example/x')]), 0)
        self.assertEqual(self.due(), [])

    def test_what_the_article_published_is_found_as_from_the_article(self):
        self.record([post('CVE-2026-1234 exploited', link='https://blog.example/1')])
        (number, _link), = self.due()
        self.assertEqual(feedstore.article_read(self.path, number, {'185.196.9.74', 'T1059.001', 'CVE-2026-1234'}), 4)
        self.assertEqual(self.due(), [])
        self.assertEqual(self.search('185.196.9.74'), ([('https://blog.example/1', 'article')], 1))
        self.assertEqual(self.search('T1059'), ([('https://blog.example/1', 'article')], 1))
        # The post names it itself: 'post', and counted once.
        self.assertEqual(self.search('CVE-2026-1234'), ([('https://blog.example/1', 'post')], 1))

    def test_a_post_whose_article_named_nothing_goes(self):
        self.record([post('A new loader', link='https://blog.example/1'),
                     post('CVE-2026-1234', link='https://blog.example/2')])
        for number, _link in self.due():
            feedstore.article_read(self.path, number, set())
        self.assertEqual(self.count('posts'), 1)
        self.assertEqual(self.search('CVE-2026-1234')[1], 1)

    def test_an_article_that_cannot_be_read_is_tried_again_then_given_up(self):
        self.record([post('A new loader', link='https://blog.example/1')])
        self.assertIs(feedstore.article_failed(self.path, 1, now=NOW), False)
        self.assertEqual(self.due(at=NOW + feedstore.RETRY_AFTER[0] - 1), [])
        self.assertEqual(len(self.due(at=NOW + feedstore.RETRY_AFTER[0])), 1)
        self.assertIs(feedstore.article_failed(self.path, 1, now=NOW + feedstore.RETRY_AFTER[0]), False)
        self.assertIs(feedstore.article_failed(self.path, 1, now=NOW + DAY), True)
        self.assertEqual((self.count('articles'), self.count('posts')), (0, 0))

    def test_a_failure_not_worth_retrying_gives_up_at_once_but_keeps_a_post_that_mentions(self):
        self.record([post('CVE-2026-1234', link='https://blog.example/1')])
        self.assertIs(feedstore.article_failed(self.path, 1, now=NOW, retry=False), True)
        self.assertEqual(self.due(at=NOW + DAY), [])
        self.assertEqual(self.search('CVE-2026-1234')[1], 1)

    def test_retention_takes_the_queue_and_what_was_found_along(self):
        self.record([post('A new loader', link='https://blog.example/1')], days=30)
        feedstore.article_read(self.path, 1, {'185.196.9.74'})
        self.record([post('Another', link='https://blog.example/2')], at=NOW + 31 * DAY, days=30)
        self.assertEqual((self.count('posts'), self.count('found'), self.count('articles')), (1, 0, 1))

    def test_an_article_read_after_its_post_went_keeps_nothing(self):
        self.record([post('A new loader', link='https://blog.example/1')])
        db = sqlite3.connect(self.path)
        db.execute('DELETE FROM posts')
        db.commit()
        db.close()
        self.assertEqual(feedstore.article_read(self.path, 1, {'185.196.9.74'}), 0)
        self.assertEqual((self.count('found'), self.count('articles')), (0, 0))

    def test_a_store_from_before_437_is_searched(self):
        db = sqlite3.connect(self.path)
        db.execute('CREATE TABLE posts (id INTEGER PRIMARY KEY, module TEXT NOT NULL, digest TEXT NOT NULL, '
                   'ts REAL NOT NULL, link TEXT, text TEXT NOT NULL, UNIQUE (module, digest))')
        db.execute('CREATE TABLE mentions (value TEXT NOT NULL, post INTEGER NOT NULL, '
                   'PRIMARY KEY (value, post)) WITHOUT ROWID')
        db.execute("INSERT INTO posts VALUES (1, 'blog', 'd', ?, 'https://blog.example/1', 'CVE-2026-1234')", (NOW,))
        db.execute("INSERT INTO mentions VALUES ('CVE-2026-1234', 1)")
        db.commit()
        db.close()
        self.assertEqual(self.search('CVE-2026-1234'), ([('https://blog.example/1', 'post')], 1))
        self.assertEqual(self.due(), [])
        # The next write adds the new tables.
        self.record([post('A new loader', link='https://blog.example/2')])
        self.assertEqual(self.due(), [(2, 'https://blog.example/2')])

    def test_no_store_has_nothing_due(self):
        self.assertEqual(self.due(), [])
        self.assertFalse(os.path.exists(self.path))


if __name__ == '__main__':
    unittest.main()
