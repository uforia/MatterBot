"""A feed entry without a description does not stop a feed module.

Not every entry has one: a Bluesky post that is only an image, a Claroty
disclosure. feedparser raises AttributeError for a field an entry lacks, and
the line every feed module copied read it unguarded, so one such entry ended
the whole feed ("object has no attribute 'description'").
"""

import unittest
from pathlib import Path

MODULES = Path(__file__).resolve().parent.parent / 'modules'
UNGUARDED = 'if len(feed.entries[count].description):'
GUARDED = "if len(feed.entries[count].get('description', '')):"


class Entry(dict):
    """Stands in for a feedparser entry: a dict whose missing keys raise AttributeError as attributes."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"object has no attribute '{name}'")


class DescriptionGuardTests(unittest.TestCase):
    def test_no_feed_module_reads_the_description_unguarded(self):
        unguarded = sorted(path.parent.name for path in MODULES.glob('*/feed.py') if UNGUARDED in path.read_text())
        self.assertEqual(unguarded, [])

    def test_the_guard_is_what_the_modules_use(self):
        # Most modules leave the reading to feedutils.rss_query(), which reads
        # the description the same guarded way (see test_feed_rss_query).
        sources = [path.read_text() for path in MODULES.glob('*/feed.py')]
        guarded = [source for source in sources if GUARDED in source or 'feedutils.rss_query(' in source]
        self.assertGreater(len(guarded), 150)
        self.assertIn("entry.get('description', '')", (MODULES / 'feedutils.py').read_text())

    def test_the_guard_takes_an_entry_with_and_without_a_description(self):
        with self.assertRaises(AttributeError):
            len(Entry(link='https://example.com/a').description)
        self.assertEqual(len(Entry(link='https://example.com/a').get('description', '')), 0)
        self.assertEqual(len(Entry(description='text').get('description', '')), 4)


class OpencveTests(unittest.TestCase):
    def test_a_refused_request_is_reported_as_a_failed_fetch(self):
        source = (MODULES / 'opencve' / 'feed.py').read_text()
        self.assertIn("raise RuntimeError(f'HTTP {response.status_code}')", source)
        self.assertLess(source.index('json_response = None'), source.index('if json_response:'))


if __name__ == '__main__':
    unittest.main()
