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
REPO_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sploitus.repos.json')
# As long as the post history remembers an entry (feedhistory.RETENTION_DAYS).
REPO_DAYS = 90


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


def _extras(cves, score, repo=None):
    extra = [f'`{cve}`' for cve in cves]
    if score:
        extra.append(f'CVSS `{score}`')
    if repo:
        extra.append(f'repo `{repo}`')
    return ' - ' + ', '.join(extra) if extra else ''


def entry_post(name, title, link, cves, score, repo=None):
    """One post: the title as a link, then what the title does not say."""
    return f'{name}: [{_label(title)}]({link})' + _extras(cves, score, repo)


def entry_line(title, link, cves, score, repo, cve):
    """The entry's line in the post of its CVE: the repository (or the title) as the link, then what the heading does not say."""
    return f'[{repo or _label(title)}]({link})' + _extras([other for other in cves if other != cve], score)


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


def entry_repo(repos, link, now):
    """(the entry's repository or None, what went wrong or None). An entry's page is read once, ever.

    The post history knows a post by its text, so an entry's text may not
    change from one cycle to the next: what the first look found, nothing
    included, is kept in `repos` and used from then on. A page that could not
    be read is therefore not read again, and its entry goes without a repository.
    """
    known = repos.get(link)
    error = None
    if not isinstance(known, dict) or not isinstance(known.get('repo'), str):
        repo = ''
        if link.startswith(_PAGES):
            try:
                found = page_repo(page_text(link))
                if found is None:
                    error = 'repository not read: the page has no JSON-LD'
                else:
                    repo = found
            except requests.exceptions.RequestException as e:
                error = f'repository not read: {type(e).__name__}: {e}'
        known = {'repo': repo}
        repos[link] = known
    known['seen'] = now
    return known['repo'] or None, error


def load_repos(path):
    try:
        with open(path, encoding='utf-8') as f:
            repos = json.load(f)
    except (OSError, ValueError):
        return {}
    return repos if isinstance(repos, dict) else {}


def save_repos(path, repos, now):
    """Written whole, or not at all. An entry not in the feed for REPO_DAYS is forgotten."""
    kept = {link: known for link, known in repos.items()
            if isinstance(known, dict) and isinstance(known.get('seen'), (int, float))
            and now - known['seen'] < REPO_DAYS * 86400}
    temporary = f'{path}.{os.getpid()}.new'
    with open(temporary, 'w', encoding='utf-8') as f:
        json.dump(kept, f)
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
    lookup = getattr(settings, 'REPOS', True)
    repos = load_repos(REPO_CACHE) if lookup else {}
    now = time.time()
    items, errors, looked = [], [], False
    for entry in feed.entries[:settings.ENTRIES]:
        title, link = entry.title, entry.link
        description = entry.get('description', '')
        # The feed's description names the CVE and the score:
        # "Proof-of-concept exploit for CVE-2023-3452. CVSS 9.8."
        cves, score = entry_facts(title, description)
        if settings.FILTER:
            wanted, score = scored(link, score)
            if not wanted:
                continue
        repo = None
        if lookup:
            looked = True
            repo, error = entry_repo(repos, link, now)
            if error:
                errors.append((link, error))
        content = entry_post(settings.NAME, title, link, cves, score, repo)
        # Several new exploits for one CVE in a cycle are one post (feedutils.grouped()).
        cve = entry_cve(title, description)
        if cve:
            content = feedutils.grouped(content, cve, entry_line(title, link, cves, score, repo, cve))
        for channel in settings.CHANNELS:
            items.append([channel, content])
    if looked:
        try:
            save_repos(REPO_CACHE, repos, now)
        except OSError as e:
            errors.append((REPO_CACHE, f'repositories not kept, the next cycle reads the pages again: {e}'))
    return feedutils.result(items, errors)

if __name__ == "__main__":
    print(query())
