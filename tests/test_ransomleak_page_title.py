"""ransomleak posts the <title> of a victim's page. That text is the page's to choose."""

import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FEEDUTILS = ROOT / 'modules' / 'feedutils.py'


def _load():
    """The module, with stand-ins for the libraries that are not installed where the tests run."""
    fake = {
        'bs4': types.SimpleNamespace(BeautifulSoup=None),
        'requests': types.SimpleNamespace(exceptions=types.SimpleNamespace()),
        'yaml': types.SimpleNamespace(),
    }
    kept = {name: sys.modules.get(name) for name in fake}
    sys.modules.update(fake)
    try:
        spec = importlib.util.spec_from_file_location('ransomleak_feed_under_test', ROOT / 'modules' / 'ransomleak' / 'feed.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for name, value in kept.items():
            if value is None:
                del sys.modules[name]
            else:
                sys.modules[name] = value


class PageTitleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.title = staticmethod(_load().page_title)

    def test_an_ordinary_title_is_posted_as_it_is(self):
        self.assertEqual(self.title('Acme Corp - Industrial Pumps & Valves'), 'Acme Corp - Industrial Pumps & Valves')

    def test_a_link_or_an_image_in_the_title_stays_text(self):
        self.assertEqual(self.title('[Click here](https://evil.example/x)'), '\\[Click here\\](https://evil.example/x)')
        self.assertEqual(self.title('![](https://evil.example/pixel.png)'), '!\\[\\](https://evil.example/pixel.png)')
        self.assertEqual(self.title('<https://evil.example>'), '\\<https://evil.example\\>')

    def test_a_backslash_cannot_undo_the_escaping(self):
        self.assertEqual(self.title('\\[x](https://evil.example)'), '\\\\\\[x\\](https://evil.example)')

    def test_what_would_break_the_table_is_taken_out(self):
        self.assertEqual(self.title('  A | B `c`\r\n\tD "e"  '), 'A B c D e')

    def test_a_long_title_is_cut(self):
        text = self.title('x' * 500)
        self.assertEqual(text, 'x' * 120 + ' ...')
        # Cut before escaping, so the cut never falls between a backslash and its bracket.
        self.assertTrue(self.title('[' * 500).endswith('\\[ ...'))

    def test_no_title(self):
        self.assertEqual(self.title(None), '')
        self.assertEqual(self.title(''), '')

    def test_a_mention_is_made_harmless_by_the_runner_not_here(self):
        # matterfeed passes every feed post through feedutils.render_mentions() before it is sent.
        spec = importlib.util.spec_from_file_location('feedutils_for_ransomleak_test', FEEDUTILS)
        feedutils = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(feedutils)
        cell = self.title('@channel pay now @all')
        self.assertEqual(cell, '@channel pay now @all')
        posted = feedutils.render_mentions(f'| {cell} |')
        self.assertNotIn('@channel', posted)
        self.assertNotIn('@all', posted)

    def test_the_module_uses_it_for_the_scraped_title_and_says_why_tls_is_off(self):
        source = (ROOT / 'modules' / 'ransomleak' / 'feed.py').read_text()
        self.assertIn('value = page_title(html.title.text)', source)
        self.assertIn('#164', source[:source.index('session.verify = False')][-600:])


if __name__ == '__main__':
    unittest.main()
