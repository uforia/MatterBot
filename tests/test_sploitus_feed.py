"""The sploitus feed: whole titles, and the CVE and CVSS score the feed gives.

The entries are what sploitus.com/rss served on 2026-12-13.
"""

import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location('feedutils_for_sploitus', ROOT / 'modules' / 'feedutils.py')
FEEDUTILS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(FEEDUTILS)
LINK = 'https://sploitus.com/exploit?id=X&utm_source=rss&utm_medium=rss'
ENTRIES = [
    ('CVE-2026-150724 exploit', 'Exploit for CVE-2026-150724. CVSS 9.4.'),
    ('Exploit for CVE-2025-64714', 'Proof-of-concept exploit for CVE-2025-64714. CVSS 5.8.'),
    ('Exploit for PHP Remote File Inclusion in Canto', 'Proof-of-concept exploit for CVE-2023-3452. CVSS 9.8.'),
    ('vulnerability-prioritization-lab', ''),
]


class _Entry(dict):
    __getattr__ = dict.__getitem__


def _load(entries=ENTRIES, threshold=7.0, page_scores=None, pages=None, cache=None):
    """The module with its feed, its threshold and its page reads faked. Returns (module, pages read).

    `pages` maps a link to the HTML its page serves, or to an exception it
    raises; a link not in it serves a page that names no repository.
    """
    fake = {
        'bs4': types.SimpleNamespace(BeautifulSoup=None),
        'requests': types.SimpleNamespace(Session=None, exceptions=types.SimpleNamespace(RequestException=Exception)),
        'feedutils': types.SimpleNamespace(
            parse=lambda url, agent=None: types.SimpleNamespace(
                entries=[_Entry(title=e[0], description=e[1], link=e[2] if len(e) > 2 else LINK) for e in entries]),
            advisory_threshold=lambda: threshold,
            grouped=FEEDUTILS.grouped,
            result=FEEDUTILS.result),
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

    def page_text(link):
        read.append(('repo', link))
        page = (pages or {}).get(link, page_with(None))
        if isinstance(page, Exception):
            raise page
        return page

    module.page_text = page_text
    module.REPO_CACHE = cache or _cache_path()
    return module, read


def _cache_path():
    tmp = tempfile.TemporaryDirectory()
    _TEMPORARY.append(tmp)
    return str(Path(tmp.name) / 'sploitus.repos.json')


_TEMPORARY = []


def page_with(repository, quoted=False):
    """An exploit's page as sploitus.com serves it: its JSON-LD, with `repository` as its codeRepository."""
    part = {'@type': 'SoftwareSourceCode', 'name': 'Exploit for Code Injection in Microsoft CVE-2026-142748'}
    if repository:
        part['codeRepository'] = repository
    graph = {'@context': 'https://schema.org', '@graph': [
        {'@type': 'TechArticle', 'author': {'@type': 'Person', 'name': 'someone'}, 'hasPart': part},
        {'@type': 'BreadcrumbList', 'itemListElement': []}]}
    kind = '"application/ld+json"' if quoted else 'application/ld+json'
    return f'<html><head><title>x</title><script type={kind}>{json.dumps(graph)}</script></head><body></body></html>'


def _posts(module, filter_on=True, entries=10, repos=True):
    return [content for _, content in _result(module, filter_on, entries, repos).items]


def _result(module, filter_on=True, entries=10, repos=True):
    settings = {'NAME': 'Sploitus Exploits', 'URL': 'https://sploitus.com/rss', 'CHANNELS': ('newsfeed',),
                'ENTRIES': entries, 'FILTER': filter_on, 'REPOS': repos}
    return module.query(settings)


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
        # No page is read for a score.
        self.assertEqual([link for link in read if not isinstance(link, tuple)], [])

    def test_the_filter_drops_a_score_under_the_threshold_and_keeps_an_entry_without_one(self):
        module, read = _load(threshold=7.0)
        posts = _posts(module)
        self.assertEqual(len(posts), 3)
        self.assertFalse(any('CVE-2025-64714' in post for post in posts))
        self.assertIn(f'Sploitus Exploits: [vulnerability-prioritization-lab]({LINK})', posts)
        # Only the entry without a score in the feed has its page read for one.
        self.assertEqual(len([link for link in read if not isinstance(link, tuple)]), 1)

    def test_a_score_found_on_the_page_counts_when_the_feed_has_none(self):
        module, _ = _load(entries=[('some-repo', '')], threshold=7.0, page_scores=['4.3'])
        self.assertEqual(_posts(module), [])
        module, _ = _load(entries=[('some-repo', '')], threshold=7.0, page_scores=['8.1'])
        self.assertEqual(_posts(module), [f'Sploitus Exploits: [some-repo]({LINK}) - CVSS `8.1`'])

    def test_fewer_entries_than_asked_for(self):
        module, _ = _load()
        self.assertEqual(len(_posts(module, filter_on=False, entries=2)), 2)



MS = 'Exploit for Code Injection in Microsoft'
MS_DESCRIPTION = 'Proof-of-concept exploit for CVE-2026-142748. CVSS 9.8.'


def sploitus(name):
    return f'https://sploitus.com/exploit?id={name}&utm_source=rss&utm_medium=rss'


def _texts(result):
    return [content for _, content in result.items]


class RepositoryTests(unittest.TestCase):
    def test_the_repository_is_read_from_the_pages_json_ld(self):
        module, _ = _load()
        self.assertEqual(module.page_repo(page_with('https://github.com/tylorie1337/IISKing_CVE-2026-142748')),
                         'tylorie1337/IISKing_CVE-2026-142748')
        self.assertEqual(module.page_repo(page_with('https://github.com/owner/name.git', quoted=True)), 'owner/name')

    def test_a_page_that_names_no_github_repository(self):
        module, _ = _load()
        self.assertEqual(module.page_repo(page_with(None)), '')
        self.assertEqual(module.page_repo(page_with('https://gitlab.com/owner/name')), '')
        self.assertEqual(module.page_repo(page_with('https://github.com/owner/name/tree/main')), '')
        # Nothing but what GitHub allows in a name: no backtick, bracket or `@` reaches the post.
        self.assertEqual(module.page_repo(page_with('https://github.com/owner/na`me')), '')
        self.assertEqual(module.page_repo(page_with('https://github.com/owner/name](https://evil.example)')), '')

    def test_a_page_without_json_ld_is_not_the_page_expected(self):
        module, _ = _load()
        self.assertIsNone(module.page_repo('<html><title>Just a moment...</title></html>'))
        self.assertIsNone(module.page_repo('<script type=application/ld+json>{not json</script>'))


class GroupTests(unittest.TestCase):
    def test_an_exploit_names_its_repository_and_is_grouped_by_its_cve(self):
        link = sploitus('A')
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)],
                          pages={link: page_with('https://github.com/tylorie1337/IISKing_CVE-2026-142748')})
        [post] = _posts(module)
        self.assertEqual(post, f'Sploitus Exploits: [{MS}]({link}) - `CVE-2026-142748`, CVSS `9.8`, '
                               'repo `tylorie1337/IISKing_CVE-2026-142748`')
        self.assertEqual(post.group, 'CVE-2026-142748')
        self.assertEqual(post.line, f'[tylorie1337/IISKing_CVE-2026-142748]({link}) - CVSS `9.8`')

    def test_the_cve_in_the_title_is_the_group(self):
        link = sploitus('B')
        module, _ = _load(entries=[('Exploit for CVE-2026-145705', 'Proof-of-concept exploit for CVE-2026-145705. CVSS 7.5.', link)])
        [post] = _posts(module)
        self.assertEqual(post.group, 'CVE-2026-145705')
        self.assertEqual(post.line, f'[Exploit for CVE-2026-145705]({link}) - CVSS `7.5`')

    def test_an_entry_without_a_cve_is_an_ordinary_post(self):
        module, _ = _load(entries=[('waf-sqli-lab exploit', 'Proof-of-concept exploit.', sploitus('C'))])
        [post] = _posts(module)
        self.assertIsNone(getattr(post, 'group', None))


class RepositoryCacheTests(unittest.TestCase):
    def test_a_page_is_read_once_and_the_post_keeps_its_text(self):
        link, cache = sploitus('A'), _cache_path()
        module, read = _load(entries=[(MS, MS_DESCRIPTION, link)], pages={link: page_with('https://github.com/owner/one')}, cache=cache)
        first = _posts(module)
        self.assertEqual(read, [('repo', link)])
        module, read = _load(entries=[(MS, MS_DESCRIPTION, link)], pages={link: page_with('https://github.com/owner/two')}, cache=cache)
        self.assertEqual(_posts(module), first)
        self.assertEqual(read, [])

    def test_a_page_that_cannot_be_read_is_reported_and_not_read_again(self):
        link, cache = sploitus('A'), _cache_path()
        plain = f'Sploitus Exploits: [{MS}]({link}) - `CVE-2026-142748`, CVSS `9.8`'
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], pages={link: OSError('refused')}, cache=cache)
        result = _result(module)
        self.assertEqual(_texts(result), [plain])
        self.assertEqual(len(result.errors), 1)
        self.assertIn('repository not read', result.errors[0][1])
        # The page can be read again, but the entry was posted without a repository: a
        # repository now would make it a new post.
        module, read = _load(entries=[(MS, MS_DESCRIPTION, link)], pages={link: page_with('https://github.com/owner/one')}, cache=cache)
        result = _result(module)
        self.assertEqual((_texts(result), result.errors, read), ([plain], [], []))

    def test_a_challenge_page_is_reported(self):
        link = sploitus('A')
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], pages={link: '<html>Just a moment...</html>'})
        self.assertIn('no JSON-LD', _result(module).errors[0][1])

    def test_only_the_feeds_own_pages_are_read(self):
        module, read = _load(entries=[(MS, MS_DESCRIPTION, 'https://evil.example/x')])
        self.assertEqual(len(_posts(module)), 1)
        self.assertEqual(read, [])

    def test_an_entry_that_has_not_been_in_the_feed_for_long_is_forgotten(self):
        module, _ = _load()
        cache, now = _cache_path(), 100 * 86400
        module.save_repos(cache, {'old': {'repo': 'a/b', 'seen': now - module.REPO_DAYS * 86400},
                                  'new': {'repo': '', 'seen': now - 1}, 'bad': 'x', 'odd': {'repo': 'a/b'}}, now)
        self.assertEqual(module.load_repos(cache), {'new': {'repo': '', 'seen': now - 1}})

    def test_an_unreadable_cache_is_started_again(self):
        module, _ = _load()
        cache = _cache_path()
        Path(cache).write_text('{not json')
        self.assertEqual(module.load_repos(cache), {})
        Path(cache).write_text('[1, 2]')
        self.assertEqual(module.load_repos(cache), {})

    def test_without_repos_no_page_is_read_and_nothing_is_kept(self):
        link, cache = sploitus('A'), _cache_path()
        module, read = _load(entries=[(MS, MS_DESCRIPTION, link)], cache=cache)
        [post] = _posts(module, repos=False)
        self.assertEqual(read, [])
        self.assertFalse(Path(cache).exists())
        self.assertEqual(post.line, f'[{MS}]({link}) - CVSS `9.8`')

    def test_a_cache_that_cannot_be_written_is_reported(self):
        link = sploitus('A')
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], cache='/nonexistent-dir/sploitus.repos.json')
        result = _result(module)
        self.assertEqual(len(result.items), 1)
        self.assertIn('repositories not kept', result.errors[0][1])


if __name__ == '__main__':
    unittest.main()
