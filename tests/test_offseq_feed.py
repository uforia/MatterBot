"""OffSeq's feed: its posts show no link preview, and are known by their link."""

import importlib.util
import re
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class _Soup:
    """A stand-in for bs4.BeautifulSoup, which is not installed where the tests run."""

    def __init__(self, markup, parser):
        self.markup = markup

    def get_text(self, separator=''):
        return re.sub(r'<[^>]+>', separator, self.markup)


class _Entry(dict):
    __getattr__ = dict.__getitem__


def _entry(title, link, description, *terms):
    return _Entry(title=title, link=link, description=description, tags=[{'term': term} for term in terms])


def _feedutils():
    spec = importlib.util.spec_from_file_location('feedutils', ROOT / 'modules' / 'feedutils.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _settings():
    spec = importlib.util.spec_from_file_location('offseq_defaults', ROOT / 'modules' / 'offseq' / 'defaults.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {k: v for k, v in vars(module).items() if not k.startswith('__')}


class OffseqTests(unittest.TestCase):
    LINK = 'https://radar.offseq.com/threat/avideo-has-authenticated-remote-code-execution-2236c1a29cbda2ac'

    def query(self, entries):
        feedutils = _feedutils()
        feedutils.parse = lambda url, **kwargs: types.SimpleNamespace(entries=entries)
        fakes = {'feedutils': feedutils, 'bs4': types.SimpleNamespace(BeautifulSoup=_Soup)}
        saved = {name: sys.modules.get(name) for name in fakes}
        sys.modules.update(fakes)
        try:
            spec = importlib.util.spec_from_file_location('offseq_feed', ROOT / 'modules' / 'offseq' / 'feed.py')
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module.query(_settings())
        finally:
            for name, module in saved.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module

    def test_its_posts_show_no_link_preview(self):
        # Its pages carry a 1200x630 preview picture (og:image, 2026-12-14).
        self.assertIs(_settings()['LINK_PREVIEWS'], False)

    def test_a_post_is_known_by_its_link_whatever_its_description(self):
        # OffSeq rewrote this entry's description between two fetches on 2026-12-14.
        before = self.query([_entry('AVideo RCE (CVE-2026-28502)', self.LINK,
                                    '<p>Summary. An authenticated RCE was identified in AVideo</p>', 'critical')])
        after = self.query([_entry('AVideo RCE (CVE-2026-28502)', self.LINK,
                                   '<p>An authenticated RCE exists in AVideo up to version 22.x</p>', 'critical')])
        self.assertEqual([channel for channel, _ in before], ['newsfeed'])
        self.assertNotEqual(before[0][1], after[0][1])
        self.assertEqual(before[0][1].identity, self.LINK)
        self.assertEqual(after[0][1].identity, self.LINK)
        self.assertTrue(before[0][1].startswith('Offseq Threat Feed: [AVideo RCE (CVE-2026-28502)](' + self.LINK + ')'))

    def test_only_critical_entries_are_posted(self):
        self.assertEqual(self.query([_entry('t', self.LINK, 'd', 'high')]), [])


if __name__ == '__main__':
    unittest.main()
