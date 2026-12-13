"""abb and cloudseclist take a known prefix off a title by what it says, not by counting characters.

The titles are from the feeds as served on 2026-12-13.
"""

import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class _Anything(types.ModuleType):
    """A module that has every name: the title functions under test use none of them."""

    def __getattr__(self, name):
        return lambda *args, **kwargs: None


def _load(name):
    """A feed module, with stand-ins for the libraries that are not installed where the tests run."""
    fake = {'bs4': types.SimpleNamespace(BeautifulSoup=None), 'requests': types.SimpleNamespace(),
            'feedutils': _Anything('feedutils')}
    kept = {key: sys.modules.get(key) for key in fake}
    sys.modules.update(fake)
    try:
        spec = importlib.util.spec_from_file_location(f'{name}_feed_under_test', ROOT / 'modules' / name / 'feed.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for key, value in kept.items():
            if value is None:
                del sys.modules[key]
            else:
                sys.modules[key] = value


class AbbTests(unittest.TestCase):
    def test_every_way_the_feed_writes_the_prefix(self):
        title = _load('abb').entry_title
        for written, expected in (
                ('Cyber Security Advisory - ABB Relion REX640', 'Advisory - ABB Relion REX640'),            # 26 characters
                ('Cyber Security Advisory -  ABB Relion REX640', 'Advisory - ABB Relion REX640'),           # 27
                ('Cyber Security Advisory -ABB Relion REX640', 'Advisory - ABB Relion REX640'),             # 25
                (' Cyber Security Advisory - ABB Relion REX640', 'Advisory - ABB Relion REX640'),
                ('Cyber Security Notification - Impact of Brotli vulnerability to BnR products',
                 'Notification - Impact of Brotli vulnerability to BnR products')):                         # 30
            with self.subTest(written=written):
                self.assertEqual(title(written), expected)

    def test_a_title_without_the_prefix_is_kept_whole(self):
        title = _load('abb').entry_title
        self.assertEqual(title('ABB Ability Edgenius update'), 'ABB Ability Edgenius update')
        self.assertEqual(title(''), '')

    def test_the_post_uses_it(self):
        source = (ROOT / 'modules' / 'abb' / 'feed.py').read_text()
        self.assertIn("': [' + entry_title(title) + ']('", source)
        self.assertNotIn('title[27:]', source.split('def query(')[1])


class CloudseclistTests(unittest.TestCase):
    def test_the_prefix_goes_whatever_its_length(self):
        title = _load('cloudseclist').entry_title
        self.assertEqual(title('\U0001F4D6 [The CloudSecList] Issue 368'), 'Issue 368')
        self.assertEqual(title('[The CloudSecList] Issue 368'), 'Issue 368')
        self.assertEqual(title('The CloudSecList: Issue 368'), 'Issue 368')

    def test_a_title_without_the_prefix_is_kept_whole(self):
        title = _load('cloudseclist').entry_title
        self.assertEqual(title('A special announcement'), 'A special announcement')

    def test_the_post_uses_it(self):
        source = (ROOT / 'modules' / 'cloudseclist' / 'feed.py').read_text()
        self.assertIn("'[Cloudseclist ' + entry_title(title) + ']('", source.replace("': [Cloudseclist '", "'[Cloudseclist '"))


if __name__ == '__main__':
    unittest.main()
