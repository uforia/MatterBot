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


def _load(entries=ENTRIES, threshold=7.0, page_scores=None, pages=None, cache=None, kev=None, epss=None, kev_cache=None):
    """The module with its feed, its threshold, its page reads and KEV and EPSS faked. Returns (module, pages read).

    `pages` maps a link to the HTML its page serves, or to an exception it
    raises; a link not in it serves a page that names no repository. `kev` is
    {CVE: (date added, ransomware)} for the KEV catalog, 304 for "not changed",
    or an exception; `epss` is {CVE: score} or an exception. The calls to
    CISA and FIRST are in `module.asked`.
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
    module.KEV_CACHE = kev_cache or str(Path(_cache_path()).with_name('sploitus.kev.json'))
    module.asked = []

    def kev_fetch(etag=None, modified=None):
        module.asked.append(('kev', etag, modified))
        if isinstance(kev, Exception):
            raise kev
        if kev == 304:
            return None, etag, modified
        listed = dict(kev or {}) or {'CVE-1999-0001': ('2021-11-03', False)}
        return ({'vulnerabilities': [{'cveID': cve, 'dateAdded': added, 'knownRansomwareCampaignUse': 'Known' if ransomware else 'Unknown'}
                                     for cve, (added, ransomware) in listed.items()]},
                '"kev-1"', 'Fri, 11 Dec 2026 20:18:40 GMT')

    def epss_fetch(cves):
        module.asked.append(('epss', tuple(cves)))
        if isinstance(epss, Exception):
            raise epss
        return {'status': 'OK', 'data': [{'cve': cve, 'epss': str(score)} for cve, score in (epss or {}).items() if cve in cves]}

    module.kev_fetch = kev_fetch
    module.epss_fetch = epss_fetch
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


def _posts(module, filter_on=True, entries=10, repos=True, kev=True, epss=True):
    return [content for _, content in _result(module, filter_on, entries, repos, kev, epss).items]


def _result(module, filter_on=True, entries=10, repos=True, kev=True, epss=True):
    settings = {'NAME': 'Sploitus Exploits', 'URL': 'https://sploitus.com/rss', 'CHANNELS': ('newsfeed',),
                'ENTRIES': entries, 'FILTER': filter_on, 'REPOS': repos, 'KEV': kev, 'EPSS': epss}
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

    def test_the_scores_come_first(self):
        # CVSS and EPSS are what a reader triages on: they lead the line, KEV after them.
        module, _ = _load()
        self.assertEqual(module.entry_post('S', 't', LINK, ['CVE-2026-2'], '9.8', 'o/r', ['2026-12-09', True], 0.03),
                         f'S: CVSS `9.8`, EPSS `3.00%`, KEV `2026-12-09` (ransomware) - [t]({LINK}) - `CVE-2026-2`, repo `o/r`')
        self.assertEqual(module.entry_post('S', 't', LINK, [], None, epss=0.5), f'S: EPSS `50.00%` - [t]({LINK})')
        self.assertEqual(module.entry_post('S', 't', LINK, [], None, 'o/r'), f'S: [t]({LINK}) - repo `o/r`')
        self.assertEqual(module.entry_heading('CVE-2026-1', '7.5', epss=0.5), '`CVE-2026-1` - CVSS `7.5`, EPSS `50.00%`')
        self.assertEqual(module.entry_heading('CVE-2026-1', None), '`CVE-2026-1`')


class QueryTests(unittest.TestCase):
    def test_posts_without_the_filter(self):
        module, read = _load()
        self.assertEqual(_posts(module, filter_on=False), [
            f'Sploitus Exploits: CVSS `9.4` - [CVE-2026-150724]({LINK})',
            f'Sploitus Exploits: CVSS `5.8` - [Exploit for CVE-2025-64714]({LINK})',
            f'Sploitus Exploits: CVSS `9.8` - [Exploit for PHP Remote File Inclusion in Canto]({LINK}) - `CVE-2023-3452`',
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
        self.assertEqual(_posts(module), [f'Sploitus Exploits: CVSS `8.1` - [some-repo]({LINK})'])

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
        self.assertEqual(post, f'Sploitus Exploits: CVSS `9.8` - [{MS}]({link}) - `CVE-2026-142748`, '
                               'repo `tylorie1337/IISKing_CVE-2026-142748`')
        self.assertEqual(post.group, 'CVE-2026-142748')
        self.assertEqual(post.line, f'[tylorie1337/IISKing_CVE-2026-142748]({link})')
        self.assertEqual(post.heading, '`CVE-2026-142748` - CVSS `9.8`')

    def test_the_cve_in_the_title_is_the_group(self):
        link = sploitus('B')
        module, _ = _load(entries=[('Exploit for CVE-2026-145705', 'Proof-of-concept exploit for CVE-2026-145705. CVSS 7.5.', link)])
        [post] = _posts(module)
        self.assertEqual(post.group, 'CVE-2026-145705')
        self.assertEqual(post.line, f'[Exploit for CVE-2026-145705]({link})')
        self.assertEqual(post.heading, '`CVE-2026-145705` - CVSS `7.5`')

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
        plain = f'Sploitus Exploits: CVSS `9.8` - [{MS}]({link}) - `CVE-2026-142748`'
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

    def test_without_repos_no_page_is_read(self):
        link = sploitus('A')
        module, read = _load(entries=[(MS, MS_DESCRIPTION, link)])
        [post] = _posts(module, repos=False)
        self.assertEqual(read, [])
        self.assertEqual(post.line, f'[{MS}]({link})')

    def test_with_nothing_to_look_up_nothing_is_kept(self):
        link, cache = sploitus('A'), _cache_path()
        module, read = _load(entries=[(MS, MS_DESCRIPTION, link)], cache=cache)
        [post] = _posts(module, repos=False, kev=False, epss=False)
        self.assertEqual((read, module.asked), ([], []))
        self.assertFalse(Path(cache).exists())
        self.assertEqual(post, f'Sploitus Exploits: CVSS `9.8` - [{MS}]({link}) - `CVE-2026-142748`')

    def test_a_cache_that_cannot_be_written_is_reported(self):
        link = sploitus('A')
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], cache='/nonexistent-dir/sploitus.repos.json')
        result = _result(module)
        self.assertEqual(len(result.items), 1)
        self.assertIn('what was found is not kept', result.errors[0][1])



KEV_MS = {'CVE-2026-142748': ('2026-12-09', True)}
SHOWN = 'EPSS `99.99%`, KEV `2026-12-09` (ransomware)'


class ExploitationTests(unittest.TestCase):
    """KEV and EPSS: whether a CVE is exploited, and how likely, shown next to its exploits."""

    def test_a_post_and_its_heading_say_whether_the_cve_is_exploited(self):
        link = sploitus('A')
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], kev=KEV_MS, epss={'CVE-2026-142748': 0.9999},
                          pages={link: page_with('https://github.com/owner/one')})
        [post] = _posts(module)
        self.assertEqual(post, f'Sploitus Exploits: CVSS `9.8`, {SHOWN} - [{MS}]({link}) - `CVE-2026-142748`, repo `owner/one`')
        self.assertEqual(post.heading, f'`CVE-2026-142748` - CVSS `9.8`, {SHOWN}')
        self.assertEqual(post.line, f'[owner/one]({link})')

    def test_a_cve_that_is_not_in_kev_and_not_scored_shows_neither(self):
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('A'))])
        [post] = _posts(module)
        self.assertEqual(post.heading, '`CVE-2026-142748` - CVSS `9.8`')
        self.assertNotIn('KEV', post)
        self.assertNotIn('EPSS', post)

    def test_kev_without_ransomware_and_a_small_score(self):
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('A'))], kev={'CVE-2026-142748': ('2026-01-02', False)},
                          epss={'CVE-2026-142748': 0.0306})
        [post] = _posts(module)
        self.assertTrue(post.startswith('Sploitus Exploits: CVSS `9.8`, EPSS `3.06%`, KEV `2026-01-02` - ['))
        self.assertTrue(post.endswith(') - `CVE-2026-142748`'))

    def test_a_score_is_rounded_down(self):
        module, _ = _load()
        self.assertEqual([module.epss_percent(value) for value in (0.99999, 1.0, 0.0306, 0.00043, 0.0)],
                         ['99.99%', '100.00%', '3.06%', '0.04%', '0.00%'])

    def test_one_question_to_each_for_the_new_entries_of_a_cycle(self):
        entries = [(MS, MS_DESCRIPTION, sploitus('A')), (MS, MS_DESCRIPTION, sploitus('B')),
                   ('Exploit for CVE-2026-145705', 'Proof-of-concept exploit for CVE-2026-145705. CVSS 7.5.', sploitus('C')),
                   ('waf-sqli-lab exploit', 'Proof-of-concept exploit.', sploitus('D'))]
        module, _ = _load(entries=entries)
        _posts(module)
        self.assertEqual(module.asked, [('kev', None, None), ('epss', ('CVE-2026-142748', 'CVE-2026-145705'))])

    def test_what_was_shown_first_is_kept_while_kev_and_epss_move_on(self):
        link, cache, kev_cache = sploitus('A'), _cache_path(), str(Path(_cache_path()).with_name('sploitus.kev.json'))
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], cache=cache, kev_cache=kev_cache, epss={'CVE-2026-142748': 0.74})
        first = _posts(module)
        # Next cycle: the CVE is in KEV now and its score went up. The entry was posted
        # with what was known then; anything else would make it a new post.
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], cache=cache, kev_cache=kev_cache, kev=KEV_MS,
                          epss={'CVE-2026-142748': 0.9999})
        self.assertEqual(_posts(module), first)
        self.assertEqual(module.asked, [])
        self.assertIn('EPSS `74.00%`', first[0])

    def test_an_entry_kept_before_kev_and_epss_keeps_its_text(self):
        link, cache = sploitus('A'), _cache_path()
        Path(cache).write_text(json.dumps({link: {'repo': 'owner/one', 'seen': 1}}))
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], cache=cache, kev=KEV_MS, epss={'CVE-2026-142748': 0.9999})
        self.assertEqual(_posts(module), [f'Sploitus Exploits: CVSS `9.8` - [{MS}]({link}) - `CVE-2026-142748`, repo `owner/one`'])
        self.assertEqual(module.asked, [])

    def test_cisa_is_asked_at_most_hourly_and_only_if_changed(self):
        kev_cache = str(Path(_cache_path()).with_name('sploitus.kev.json'))
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('A'))], kev_cache=kev_cache, kev=KEV_MS)
        _posts(module)
        # Within the hour: the kept catalog, CISA is not asked.
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('B'))], kev_cache=kev_cache, kev={})
        [post] = _posts(module)
        self.assertIn('KEV `2026-12-09`', post)
        self.assertEqual([call[0] for call in module.asked], ['epss'])
        # An hour on: asked "if changed since", and "not changed" keeps the catalog.
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('C'))], kev_cache=kev_cache, kev=304)
        module.time = types.SimpleNamespace(time=lambda: __import__('time').time() + module.KEV_CHECK + 1)
        [post] = _posts(module)
        self.assertIn('KEV `2026-12-09`', post)
        self.assertEqual(module.asked[0], ('kev', '"kev-1"', 'Fri, 11 Dec 2026 20:18:40 GMT'))

    def test_cisa_unreadable_uses_the_catalog_from_before_or_shows_no_kev(self):
        kev_cache = str(Path(_cache_path()).with_name('sploitus.kev.json'))
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('A'))], kev=OSError('refused'), kev_cache=kev_cache)
        result = _result(module)
        self.assertEqual(len(result.items), 1)
        self.assertNotIn('KEV', result.items[0][1])
        self.assertIn('KEV not read: OSError: refused', result.errors[0][1])
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('B'))], kev=KEV_MS, kev_cache=kev_cache)
        _posts(module)
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('C'))], kev=OSError('refused'), kev_cache=kev_cache)
        module.time = types.SimpleNamespace(time=lambda: __import__('time').time() + module.KEV_CHECK + 1)
        result = _result(module)
        self.assertIn('KEV `2026-12-09`', result.items[0][1])
        self.assertIn('the copy from before is used', result.errors[0][1])

    def test_epss_unreadable_is_reported_and_not_asked_again_for_that_entry(self):
        link, cache = sploitus('A'), _cache_path()
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], cache=cache, epss=OSError('timed out'))
        result = _result(module)
        self.assertNotIn('EPSS', result.items[0][1])
        self.assertIn('EPSS not read', result.errors[0][1])
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, link)], cache=cache, epss={'CVE-2026-142748': 0.9})
        self.assertNotIn('EPSS', _posts(module)[0])
        self.assertEqual(module.asked, [])

    def test_switched_off_they_are_not_asked(self):
        module, _ = _load(entries=[(MS, MS_DESCRIPTION, sploitus('A'))], kev=KEV_MS, epss={'CVE-2026-142748': 0.9})
        [post] = _posts(module, kev=False, epss=False)
        self.assertEqual(module.asked, [])
        self.assertNotIn('KEV', post)

    def test_only_well_formed_values_are_shown(self):
        module, _ = _load()
        self.assertEqual(module.kev_index({'vulnerabilities': [
            {'cveID': 'cve-2026-1111', 'dateAdded': '2026-12-09', 'knownRansomwareCampaignUse': 'Known'},
            {'cveID': 'CVE-2026-2222', 'dateAdded': '9 Dec 2026'},
            {'cveID': '`@channel`', 'dateAdded': '2026-12-09'}, 'junk']}), {'CVE-2026-1111': ['2026-12-09', True]})
        for catalog in ({}, {'vulnerabilities': []}, [1], None):
            with self.assertRaises(ValueError):
                module.kev_index(catalog)
        module.epss_fetch = lambda cves: {'data': [{'cve': 'CVE-2026-1111', 'epss': '1.5'}, {'cve': 'CVE-2026-2222', 'epss': 'nan'},
                                                   {'cve': 'CVE-2026-3333', 'epss': 'x'}, {'cve': '@all', 'epss': '0.5'},
                                                   {'cve': 'CVE-2026-4444', 'epss': '0.25'}, 'junk']}
        self.assertEqual(module.epss_scores(['CVE-2026-1111'], []), {'CVE-2026-4444': 0.25})
        self.assertEqual(module._shown({'repo': '', 'kev': ['soon', True], 'epss': True}), (None, None, None))


if __name__ == '__main__':
    unittest.main()
