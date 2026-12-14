#!/usr/bin/env python3

# Every module must set the CHANNELS variable to indicate where information should be sent to in Mattermost
#
# Every module must implement the query() function.
# This query() function is called by the main worker and has only one parameter: the number of historic
# items that should be returned in the list.
#
# Every module must return a list [...] with 0, 1 ... n entries
# of 2-tuples: ('<channel>', '<content>')
#
# <channel>: basically the destination channel in Mattermost, e.g. 'Newsfeed', 'Incident', etc.
# <content>: the content of the message, MD format possible

import bs4
try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils
import json
import math
import os
import re
import requests
import sys
import time

_CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)
_CVSS_RE = re.compile(r'CVSS\s+(\d{1,2}(?:\.\d)?)')
_SUFFIX = ' exploit'
_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}
# Only the feed's own pages are read for a repository.
_PAGES = 'https://sploitus.com/'
# An exploit's page names its GitHub repository in its JSON-LD:
# {"@graph": [{"@type": "TechArticle", "hasPart": {"codeRepository": "https://github.com/<owner>/<name>"}}]}
_LD_RE = re.compile(r'<script[^>]*\btype=["\']?application/ld\+json["\']?[^>]*>(.*?)</script>', re.S | re.I)
_REPO_RE = re.compile(r'https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100})/?')
# What was found for each entry when it was first seen: its repository, and its
# CVE's KEV listing and EPSS score. (The name is from when it held repositories only.)
REPO_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sploitus.repos.json')
# As long as the post history remembers an entry (feedhistory.RETENTION_DAYS).
REPO_DAYS = 90
_AGENT = {'User-Agent': 'MatterBot RSS Automation 1.0'}
KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
KEV_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sploitus.kev.json')
# CISA's catalog (some 2 MB) is asked for at most this often, and then only "if changed since".
KEV_CHECK = 3600
EPSS_URL = 'https://api.first.org/data/v1/epss'
_DATE_RE = re.compile(r'\d{4}-\d{2}-\d{2}')


def entry_title(title):
    """The feed's title without the ' exploit' some of its titles end in.

    This was `title[:-8]` for every title. The feed also has titles that do not
    end that way ("Exploit for CVE-2025-64714"), and those lost their last
    eight characters.
    """
    title = ' '.join((title or '').split())
    if title.lower().endswith(_SUFFIX):
        title = title[:-len(_SUFFIX)]
    return title


def entry_facts(title, description):
    """(the CVEs the description names that the title does not, the CVSS score in it or None)."""
    description = description or ''
    named = {cve.upper() for cve in _CVE_RE.findall(title or '')}
    cves = []
    for cve in _CVE_RE.findall(description):
        cve = cve.upper()
        if cve not in named and cve not in cves:
            cves.append(cve)
    score = _CVSS_RE.search(description)
    return cves, (score.group(1) if score else None)


def entry_cve(title, description):
    """The CVE an entry is about: the first its title names, else the first its description names."""
    found = _CVE_RE.findall(title or '') or _CVE_RE.findall(description or '')
    return found[0].upper() if found else None


def _label(title):
    # A title is another site's text inside our link: it may not close the link.
    return entry_title(title).replace('[', '(').replace(']', ')')


def _scores(score, kev=None, epss=None):
    """How much an exploit matters, said first: its CVSS and EPSS scores, then its KEV listing. '' for none."""
    shown = []
    if score:
        shown.append(f'CVSS `{score}`')
    if epss is not None:
        shown.append(f'EPSS `{epss_percent(epss)}`')
    if kev:
        shown.append(f'KEV `{kev[0]}`' + (' (ransomware)' if kev[1] else ''))
    return ', '.join(shown)


def _extras(cves, repo=None):
    extra = [f'`{cve}`' for cve in cves]
    if repo:
        extra.append(f'repo `{repo}`')
    return ' - ' + ', '.join(extra) if extra else ''


def epss_percent(epss):
    """An EPSS probability as a percentage, rounded down: 0.99999 is not "100.00%"."""
    return f'{math.floor(round(epss * 10000, 6)) / 100:.2f}%'


def entry_post(name, title, link, cves, score, repo=None, kev=None, epss=None):
    """One post: its scores (CVSS, EPSS, KEV) first, then the title as a link, then what the title does not say."""
    scores = _scores(score, kev, epss)
    lead = f'{scores} - ' if scores else ''
    return f'{name}: {lead}[{_label(title)}]({link})' + _extras(cves, repo)


def entry_heading(cve, score, kev=None, epss=None):
    """What the exploits for one CVE share, said once at the top of their post: the CVE, then its scores."""
    scores = _scores(score, kev, epss)
    return f'`{cve}`' + (f' - {scores}' if scores else '')


def entry_line(title, link, cves, repo, cve):
    """The entry's line in the post of its CVE: the repository (or the title) as the link, then what the heading does not say."""
    return f'[{repo or _label(title)}]({link})' + _extras([other for other in cves if other != cve])


def page_repo(html):
    """The GitHub repository (`owner/name`) an exploit's page names in its JSON-LD.

    '' when its JSON-LD names none (an entry that is not from GitHub). None
    when the page has no JSON-LD that can be read: not the page this expects
    (a challenge page, a new layout).
    """
    read = False
    for block in _LD_RE.findall(html or ''):
        try:
            data = json.loads(block)
        except (ValueError, RecursionError):
            continue
        read = True
        for value in _values(data, 'codeRepository'):
            match = _REPO_RE.fullmatch(value.strip()) if isinstance(value, str) else None
            if match:
                return match.group(1).removesuffix('.git')
    return '' if read else None


def _values(data, key):
    """Every value under `key`, at any depth of parsed JSON."""
    found, stack = [], [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if key in node:
                found.append(node[key])
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def page_text(link):
    with requests.Session() as session:
        response = session.get(link, headers=_HEADERS, timeout=(10, 30))
        response.raise_for_status()
        return response.text


def page_repository(link):
    """(the repository the entry's page names, '' for none; what went wrong, or None)."""
    if not link.startswith(_PAGES):
        return '', None
    try:
        found = page_repo(page_text(link))
    except requests.exceptions.RequestException as e:
        return '', f'repository not read: {type(e).__name__}: {e}'
    if found is None:
        return '', 'repository not read: the page has no JSON-LD'
    return found, None


def kev_index(catalog):
    """{CVE: [date added, known ransomware use]} from CISA's KEV catalog. Raises ValueError for anything else."""
    listed = catalog.get('vulnerabilities') if isinstance(catalog, dict) else None
    if not isinstance(listed, list):
        raise ValueError('not a KEV catalog')
    index = {}
    for item in listed:
        if not isinstance(item, dict):
            continue
        cve, added = str(item.get('cveID', '')).upper(), str(item.get('dateAdded', ''))
        if _CVE_RE.fullmatch(cve) and _DATE_RE.fullmatch(added):
            index[cve] = [added, item.get('knownRansomwareCampaignUse') == 'Known']
    if not index:
        raise ValueError('the KEV catalog lists no vulnerabilities')
    return index


def kev_fetch(etag=None, modified=None):
    """(CISA's KEV catalog, or None when it has not changed since `etag`/`modified`; its ETag; its Last-Modified)."""
    headers = dict(_AGENT)
    if etag:
        headers['If-None-Match'] = etag
    if modified:
        headers['If-Modified-Since'] = modified
    with requests.Session() as session:
        response = session.get(KEV_URL, headers=headers, timeout=(10, 60))
        if response.status_code == 304:
            return None, etag, modified
        response.raise_for_status()
        return response.json(), response.headers.get('ETag'), response.headers.get('Last-Modified')


def known_exploited(now, errors):
    """{CVE: [date added, known ransomware use]} of CISA's KEV catalog, or None when there is none to go by.

    The catalog is kept in KEV_CACHE and asked for again at most every
    KEV_CHECK seconds, "only if changed". When CISA cannot be read, the copy
    from before is used.
    """
    kept = load_repos(KEV_CACHE)
    cves = kept.get('cves') if isinstance(kept.get('cves'), dict) else None
    checked = kept.get('checked') if isinstance(kept.get('checked'), (int, float)) else 0
    if cves is not None and 0 <= now - checked < KEV_CHECK:
        return cves
    etag, modified = (kept.get('etag'), kept.get('modified')) if cves is not None else (None, None)
    try:
        catalog, etag, modified = kev_fetch(etag if isinstance(etag, str) else None,
                                            modified if isinstance(modified, str) else None)
        if catalog is not None or cves is None:
            cves = kev_index(catalog)
    except (requests.exceptions.RequestException, ValueError) as e:
        kept_note = ', the copy from before is used' if cves is not None else ''
        errors.append((KEV_URL, f'KEV not read{kept_note}: {type(e).__name__}: {e}'))
        return cves
    try:
        _write(KEV_CACHE, {'checked': now, 'etag': etag, 'modified': modified, 'cves': cves})
    except OSError as e:
        errors.append((KEV_CACHE, f'KEV catalog not kept, CISA is asked again next time: {e}'))
    return cves


def epss_fetch(cves):
    with requests.Session() as session:
        response = session.get(EPSS_URL, params={'cve': ','.join(cves)}, headers=_AGENT, timeout=(10, 30))
        response.raise_for_status()
        return response.json()


def epss_scores(cves, errors):
    """{CVE: EPSS probability} from FIRST for `cves`. A CVE EPSS has not scored is left out."""
    try:
        answer = epss_fetch(cves)
    except (requests.exceptions.RequestException, ValueError) as e:
        errors.append((EPSS_URL, f'EPSS not read: {type(e).__name__}: {e}'))
        return {}
    rows = answer.get('data') if isinstance(answer, dict) else None
    scores = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        cve = str(row.get('cve', '')).upper()
        try:
            value = float(row.get('epss'))
        except (TypeError, ValueError):
            continue
        if _CVE_RE.fullmatch(cve) and 0 <= value <= 1:
            scores[cve] = value
    return scores


def learn(known, new, look, now, errors):
    """Keep in `known` what is shown of each new (link, CVE): its repository, its CVE's KEV listing and EPSS score.

    Looked up once, when the entry is first seen, and never again. The post
    history knows a post by its text, so an entry's text may not change while
    it is in the feed: an EPSS score that moves, a page that works again or a
    CVE that is added to KEV later would make it a new post. What could not be
    found the first time stays unknown, and is reported.
    """
    cves = sorted({cve for _, cve in new if cve})
    kev = (known_exploited(now, errors) or {}) if look['KEV'] and cves else {}
    epss = epss_scores(cves, errors) if look['EPSS'] and cves else {}
    for link, cve in new:
        repo, error = page_repository(link) if look['REPOS'] else ('', None)
        if error:
            errors.append((link, error))
        known[link] = {'repo': repo, 'kev': kev.get(cve), 'epss': epss.get(cve)}


def _shown(facts):
    """(repository, KEV listing, EPSS score) of an entry's kept facts, each None when there is none."""
    kev, epss = facts.get('kev'), facts.get('epss')
    if not (isinstance(kev, list) and len(kev) == 2 and isinstance(kev[0], str) and _DATE_RE.fullmatch(kev[0])):
        kev = None
    if isinstance(epss, bool) or not isinstance(epss, (int, float)) or not 0 <= epss <= 1:
        epss = None
    return facts.get('repo') or None, kev, epss


def load_repos(path):
    try:
        with open(path, encoding='utf-8') as f:
            repos = json.load(f)
    except (OSError, ValueError):
        return {}
    return repos if isinstance(repos, dict) else {}


def save_repos(path, repos, now):
    """Written whole, or not at all. An entry not in the feed for REPO_DAYS is forgotten."""
    _write(path, {link: known for link, known in repos.items()
                  if isinstance(known, dict) and isinstance(known.get('seen'), (int, float))
                  and now - known['seen'] < REPO_DAYS * 86400})


def _write(path, value):
    """Written whole, or not at all."""
    temporary = f'{path}.{os.getpid()}.new'
    with open(temporary, 'w', encoding='utf-8') as f:
        json.dump(value, f)
    os.replace(temporary, path)


def importScore():
    # opencve's threshold score, or feedutils' own when modules/opencve is not installed.
    return feedutils.advisory_threshold()

def checkPage(link):
    try:
        with requests.Session() as session:
            response = session.get(link, headers=_HEADERS, timeout=(10, 30))
                # 'User-Agent': 'MatterBot RSS Automation 1.0'
            response.raise_for_status()
            data = bs4.BeautifulSoup(response.content, "html.parser")
            matches = data.select('div.tile-subtitle.text-gray') # Check if feed url contains CVSS property on page
    except requests.exceptions.RequestException:
        matches = False
    return matches


def scored(link, score):
    """(whether the entry is posted, the score to show it with), with the filter on."""
    threshold = importScore()
    if score is None:
        # No score in the feed: read it from the entry's page, as before.
        matches = checkPage(link)
        scores = [found.text.strip()[-3:] for found in matches] if matches else []
    else:
        scores = [score]
    # An entry without any score is posted; one with a score has to meet the threshold.
    wanted = not scores
    for value in scores:
        try:
            if float(value) >= threshold:
                wanted = True
        except ValueError:
            wanted = True
    return wanted, score or ''.join(scores)


def query(settings=None):
    if settings:
        try:
            from types import SimpleNamespace
            settings = SimpleNamespace(**settings)
        except:
            pass
    else:
        import defaults as settings
        try:
            import settings as _override
            settings.__dict__.update({k: v for k, v in vars(_override).items() if not k.startswith('__')})
        except ImportError:
            pass
    feed = feedutils.parse(settings.URL, agent='MatterBot RSS Automation 1.0')
    look = {name: bool(getattr(settings, name, True)) for name in ('REPOS', 'KEV', 'EPSS')}
    keep = any(look.values())
    known = load_repos(REPO_CACHE) if keep else {}
    now = time.time()
    items, errors, wanted = [], [], []
    for entry in feed.entries[:settings.ENTRIES]:
        title, link = entry.title, entry.link
        description = entry.get('description', '')
        # The feed's description names the CVE and the score:
        # "Proof-of-concept exploit for CVE-2023-3452. CVSS 9.8."
        cves, score = entry_facts(title, description)
        if settings.FILTER:
            posted, score = scored(link, score)
            if not posted:
                continue
        wanted.append((title, link, cves, score, entry_cve(title, description)))
    if keep and wanted:
        new = {link: cve for _, link, _, _, cve in wanted
               if not (isinstance(known.get(link), dict) and isinstance(known[link].get('repo'), str))}
        if new:
            learn(known, list(new.items()), look, now, errors)
    for title, link, cves, score, cve in wanted:
        facts = known.get(link) if keep else None
        facts = facts if isinstance(facts, dict) else {}
        facts['seen'] = now
        repo, kev, epss = _shown(facts)
        content = entry_post(settings.NAME, title, link, cves, score, repo, kev, epss)
        # Several new exploits for one CVE in a cycle are one post (feedutils.grouped()).
        if cve:
            content = feedutils.grouped(content, cve, entry_line(title, link, cves, repo, cve),
                                        heading=entry_heading(cve, score, kev, epss))
        for channel in settings.CHANNELS:
            items.append([channel, content])
    if keep and wanted:
        try:
            save_repos(REPO_CACHE, known, now)
        except OSError as e:
            errors.append((REPO_CACHE, f'what was found is not kept, the next cycle looks it up again: {e}'))
    return feedutils.result(items, errors)

if __name__ == "__main__":
    print(query())
