"""feedutils.Seen: which rows a feed module posted before, without shelve.

A module that puts the new rows of a source in one table keeps its own
history of rows; matterfeed's post history (feedhistory) only knows whole
posts. The rules that matter to an operator: the first run on a new file
posts nothing, a row is posted once, and what was recorded survives the
module's process being killed.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FEEDUTILS = ROOT / 'modules' / 'feedutils.py'
DAY = 86400


def _feedutils():
    spec = importlib.util.spec_from_file_location('feedutils_for_seen_test', FEEDUTILS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Clock:
    def __init__(self, at=1_800_000_000.0):
        self.at = at

    def __call__(self):
        return self.at


class SeenTests(unittest.TestCase):
    def setUp(self):
        self.feedutils = _feedutils()
        self.workdir = tempfile.mkdtemp(prefix='mbseen-')
        self.addCleanup(lambda: shutil.rmtree(self.workdir, ignore_errors=True))
        self.path = os.path.join(self.workdir, 'history.seen')
        self.clock = Clock()

    def open(self, **kwargs):
        store = self.feedutils.Seen(self.path, now=self.clock, **kwargs)
        self.addCleanup(store.close)
        return store

    def seeded(self, *rows):
        """A store that has had its first run, in which the source served `rows`."""
        first = self.open()
        for row in rows or ('seed',):
            first.seen(row)
        first.close()
        return self.open()

    def test_the_first_run_says_every_row_was_seen_and_records_it(self):
        store = self.open()
        self.assertTrue(store.first_run)
        self.assertTrue(store.seen('a'))
        self.assertTrue(store.seen(('CVE-2026-0001', '2026-12-18')))
        store.close()
        again = self.open()
        self.assertFalse(again.first_run)
        self.assertTrue(again.seen('a'))
        self.assertTrue(again.seen(('CVE-2026-0001', '2026-12-18')))

    def test_after_the_first_run_a_new_row_is_new_until_it_is_recorded(self):
        store = self.seeded('a')
        self.assertFalse(store.seen('b'))
        self.assertFalse(store.seen('b'))  # asking does not record
        store.record('b')
        self.assertTrue(store.seen('b'))
        store.close()
        self.assertTrue(self.open().seen('b'))

    def test_a_run_that_asked_about_nothing_does_not_use_up_the_first_run(self):
        self.open().close()  # the source could not be reached
        store = self.open()
        self.assertTrue(store.first_run)
        self.assertTrue(store.seen('a'))

    def test_a_tuple_and_a_list_of_the_same_values_are_the_same_row(self):
        store = self.seeded()
        store.record(('VAR-1', '2026-12-18'))
        self.assertTrue(store.seen(['VAR-1', '2026-12-18']))
        self.assertFalse(store.seen(('VAR-1', '2026-12-19')))

    def test_text_that_is_not_ascii_is_kept_apart(self):
        store = self.seeded()
        store.record('| Müller | 2026-12-18 |')
        self.assertTrue(store.seen('| Müller | 2026-12-18 |'))
        self.assertFalse(store.seen('| Muller | 2026-12-18 |'))

    def test_a_store_is_true_when_it_holds_nothing(self):
        # The modules guard their work with `if history:`.
        self.assertTrue(self.open())

    def test_a_row_the_source_stopped_serving_is_forgotten_after_the_retention(self):
        store = self.seeded()
        store.record('gone')
        store.record('served')
        store.close()
        self.clock.at += 60 * DAY
        self.assertTrue(self.open().seen('served'))  # asked about: kept
        self.clock.at += 60 * DAY  # 'gone' was last touched 120 days ago, 'served' 60
        store = self.open()
        self.assertFalse(store.seen('gone'))
        self.assertTrue(store.seen('served'))

    def test_what_was_recorded_survives_the_process_being_killed(self):
        self.seeded().close()
        script = textwrap.dedent(f"""
            import importlib.util, os
            spec = importlib.util.spec_from_file_location('feedutils_killed', {str(FEEDUTILS)!r})
            feedutils = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(feedutils)
            store = feedutils.Seen({self.path!r})
            store.record('posted before the kill')
            os._exit(9)  # no close(), no interpreter shutdown: what a killed worker leaves
        """)
        done = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 9, done.stderr)
        self.assertTrue(self.open().seen('posted before the kill'))

    def test_the_store_does_not_use_shelve_or_pickle(self):
        source = FEEDUTILS.read_text()
        self.assertNotIn('import shelve', source)
        self.assertNotIn('import pickle', source)


class SeenPathTests(unittest.TestCase):
    def setUp(self):
        self.seen_path = _feedutils().seen_path

    def test_the_file_is_next_to_the_module_and_named_after_its_history_setting(self):
        module_file = os.path.join(os.sep, 'srv', 'matterbot', 'modules', 'variot', 'feed.py')
        self.assertEqual(self.seen_path(module_file, 'history.cache'),
                         os.path.join(os.sep, 'srv', 'matterbot', 'modules', 'variot', 'history.seen'))

    def test_it_never_names_the_old_shelve_file(self):
        module_file = os.path.join(os.sep, 'srv', 'modules', 'opencve', 'feed.py')
        for history in ('history.cache', 'history', 'opencve.cache'):
            self.assertNotEqual(os.path.basename(self.seen_path(module_file, history)), history)

    def test_an_absolute_history_setting_keeps_its_directory(self):
        history = os.path.join(os.sep, 'var', 'lib', 'matterbot', 'opencve.cache')
        self.assertEqual(self.seen_path(os.path.join(os.sep, 'srv', 'modules', 'opencve', 'feed.py'), history),
                         os.path.join(os.sep, 'var', 'lib', 'matterbot', 'opencve.seen'))


if __name__ == '__main__':
    unittest.main()
