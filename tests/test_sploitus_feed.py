"""The sploitus feed: whole titles, and the CVE and CVSS score the feed gives.

The entries are what sploitus.com/rss served on 2026-12-13.
"""

import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = 'https://sploitus.com/exploit?id=X&utm_source=rss&utm_medium=rss'
ENTRIES = [
    ('CVE-2026-150724 exploit', 'Exploit for CVE-2026-150724. CVSS 9.4.'),
    ('Exploit for CVE-2025-64714', 'Proof-of-concept exploit for CVE-2025-64714. CVSS 5.8.'),
    ('Exploit for PHP Remote File Inclusion in Canto', 'Proof-of-concept exploit for CVE-2023-3452. CVSS 9.8.'),
    ('vulnerability-prioritization-lab', ''),
]


class _Entry(dict):
    __getattr__ = dict.__getitem__


def _load(entries=ENTRIES, threshold=7.0, page_scores=None):
    """The module with its feed, its threshold and its page reads faked. Returns (module, pages read)."""
    fake = {
        'bs4': types.SimpleNamespace(BeautifulSoup=None),
        'requests': types.SimpleNamespace(Session=None, exceptions=types.SimpleNamespace(RequestException=Exception)),
        'feedutils': types.SimpleNamespace(
            parse=lambda url, agent=None: types.SimpleNamespace(
                entries=[_Entry(title=t, link=LINK, description=d) for t, d in entries]),
            module_default=lambda module, name: threshold),
    }
    kept = {name: sys.modules.get(name) for name in fake}
    sys.modules.update(fake)
    try:
        spec = importlib.util.spec_from_file_location('sploitus_feed_under_test', ROOT / 'modules' / 'sploitus' / 'feed.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        for name, value in kept.items():
            if value is None:
                del sys.modules[name]
            else:
                sys.modules[name] = value
    read = []

    def check_page(link):
        read.append(link)
        return [types.SimpleNamespace(text=f'CVSS {score}') for score in (page_scores or [])]

    module.checkPage = check_page
    return module, read


def _posts(module, filter_on=True, entries=10):
    settings = {'NAME': 'Sploitus Exploits', 'URL': 'https://sploitus.com/rss', 'CHANNELS': ('newsfeed',),
                'ENTRIES': entries, 'FILTER': filter_on}
    return [content for _, content in module.query(settings)]


class TitleTests(unittest.TestCase):
    def test_only_a_title_that_ends_in_exploit_loses_it(self):
        module, _ = _load()
        self.assertEqual(module.entry_title('CVE-2026-150724 exploit'), 'CVE-2026-150724')
        self.assertEqual(module.entry_title('Exploit for CVE-2025-64714'), 'Exploit for CVE-2025-64714')
        self.assertEqual(module.entry_title('Exploit for PHP Remote File Inclusion in Canto'),
                         'Exploit for PHP Remote File Inclusion in Canto')
        self.assertEqual(module.entry_title('CVEs'), 'CVEs')

    def test_the_cve_is_added_when_the_title_does_not_name_it(self):
        module, _ = _load()
        self.assertEqual(module.entry_facts(*ENTRIES[2]), (['CVE-2023-3452'], '9.8'))
        self.assertEqual(module.entry_facts(*ENTRIES[1]), ([], '5.8'))
        self.assertEqual(module.entry_facts(*ENTRIES[3]), ([], None))

    def test_a_title_cannot_close_the_link(self):
        module, _ = _load()
        self.assertEqual(module.entry_post('S', 'a](https://evil.example) [b', LINK, [], None),
                         f'S: [a)(https://evil.example) (b]({LINK})')


class QueryTests(unittest.TestCase):
    def test_posts_without_the_filter(self):
        module, read = _load()
        self.assertEqual(_posts(module, filter_on=False), [
            f'Sploitus Exploits: [CVE-2026-150724]({LINK}) - CVSS `9.4`',
            f'Sploitus Exploits: [Exploit for CVE-2025-64714]({LINK}) - CVSS `5.8`',
            f'Sploitus Exploits: [Exploit for PHP Remote File Inclusion in Canto]({LINK}) - `CVE-2023-3452`, CVSS `9.8`',
            f'Sploitus Exploits: [vulnerability-prioritization-lab]({LINK})',
        ])
        self.assertEqual(read, [])

    def test_the_filter_drops_a_score_under_the_threshold_and_keeps_an_entry_without_one(self):
        module, read = _load(threshold=7.0)
        posts = _posts(module)
        self.assertEqual(len(posts), 3)
        self.assertFalse(any('CVE-2025-64714' in post for post in posts))
        self.assertIn(f'Sploitus Exploits: [vulnerability-prioritization-lab]({LINK})', posts)
        # Only the entry without a score in the feed has its page read.
        self.assertEqual(len(read), 1)

    def test_a_score_found_on_the_page_counts_when_the_feed_has_none(self):
        module, _ = _load(entries=[('some-repo', '')], threshold=7.0, page_scores=['4.3'])
        self.assertEqual(_posts(module), [])
        module, _ = _load(entries=[('some-repo', '')], threshold=7.0, page_scores=['8.1'])
        self.assertEqual(_posts(module), [f'Sploitus Exploits: [some-repo]({LINK}) - CVSS `8.1`'])

    def test_fewer_entries_than_asked_for(self):
        module, _ = _load()
        self.assertEqual(len(_posts(module, filter_on=False, entries=2)), 2)


if __name__ == '__main__':
    unittest.main()
