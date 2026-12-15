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

import concurrent.futures
import html
import json
import os
import re
import time

from argostranslate import package, translate
try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils

AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"

# --- The English page of an entry --------------------------------------------
#
# INCIBE writes every feed in Spanish, the ones under /en/ too, but much of what
# it publishes has an English page as well. Putting /en/ in front of a Spanish
# address does not reach it: the path is translated too, and the Spanish path
# under /en/ is a "page not found" page, served with HTTP 200.
#
# - A vulnerability (a CVE) has one page in both languages, and its English
#   address is its Spanish one with the path translated:
#   /incibe-cert/alerta-temprana/vulnerabilidades/cve-... becomes
#   /en/incibe-cert/early-warning/vulnerabilities/cve-....
# - Anything else is a node, whose id is in the entry's guid ("718994 at
#   https://www.incibe.es"), and /en/node/<id> serves its English page. Whether
#   there is one, and its English title and address, is read from that page.
#   INCIBE translates what it writes itself (its own advisories, the
#   cybersecurity highlights) and not what it passes on (vendor advisories, the
#   blog): those are posted as before, with a machine-translated title.
#
# A post is known by its text, so an entry that went out in Spanish and later in
# English would be posted twice. What became of each node -- English, or as
# before because there is no English page, or it could not be read, or not in
# time -- is therefore decided once and kept in a file next to this one, for as
# long as the node is in a feed. A node is looked at again only when its Spanish
# title changes ("[Actualización ...]"): a revised advisory is posted again, as
# it always was.
#
# Without that file (the first run, or it was lost), every node in the feeds is
# taken as posted already, as before, and none is looked up: the entries the
# channel has seen are not posted a second time in English, and a page takes up
# to a few seconds, too long for 50 of them in one run. The feeds are read in
# full for it, not "only if changed", so that no node is missed.
SITE = 'https://www.incibe.es'
_NODE = re.compile(r'^(\d+) at https://www\.incibe\.es/?$')
_CVE = re.compile(r'^https://www\.incibe\.es/incibe-cert/alerta-temprana/vulnerabilidades/([A-Za-z0-9._-]+)$')
_ALTERNATE = re.compile(r'<link\s+rel="alternate"\s+hreflang="(es|en)"\s+href="([^"]+)"')
_TITLE = re.compile(r'<title>([^<]*)</title>')
_SITE_NAME = re.compile(r'(\s*\|\s*(INCIBE-CERT|INCIBE))+\s*$')
LOOKUP_SECONDS = 20   # all lookups of one run; the module has 60 in all (Modules.timeout)
LOOKUP_WORKERS = 4
PAGE_BYTES = 1 << 20  # a page is 120-260 KB
FORGET_AFTER = 30 * 86400
ERROR_SOURCE = 'English pages'


def node(entry):
    """The id of an entry's node, from its guid, or None."""
    match = _NODE.match(str(getattr(entry, 'id', '') or ''))
    return match.group(1) if match else None


def english_cve(link):
    """The English address of a vulnerability's page, or None when `link` is not one."""
    match = _CVE.match(str(link))
    return f'{SITE}/en/incibe-cert/early-warning/vulnerabilities/{match.group(1)}' if match else None


def english_of(page, link):
    """(title, address) of the English page `page` (/en/node/<id>), or None when it has none.

    Only a page that names `link`, the feed entry's own address, as its Spanish
    version is taken: the "page not found" page has an English version too.
    """
    alternates = dict(_ALTERNATE.findall(page))
    english = html.unescape(alternates.get('en', ''))
    if html.unescape(alternates.get('es', '')) != link or not english.startswith(SITE + '/en/'):
        return None
    match = _TITLE.search(page)
    title = ' '.join(_SITE_NAME.sub('', html.unescape(match.group(1))).split()) if match else ''
    return (title, english) if title else None


def fetch_page(url):
    import urllib.request
    request = urllib.request.Request(url, headers={'User-Agent': AGENT})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read(PAGE_BYTES).decode('utf-8', 'replace')


def look_up(nid, link):
    return english_of(fetch_page(f'{SITE}/en/node/{nid}'), link)


def load_known(path):
    """What was decided for each node, or None when there is no file to say (the first run) or it cannot be read."""
    try:
        with open(path, encoding='utf-8') as f:
            known = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(known, dict):
        return None
    return {nid: entry for nid, entry in known.items() if isinstance(entry, dict)}


def save_known(path, known, now):
    """Written whole, or not at all."""
    known = {nid: entry for nid, entry in known.items() if now - entry.get('seen', 0) < FORGET_AFTER}
    temporary = f'{path}.{os.getpid()}.new'
    with open(temporary, 'w', encoding='utf-8') as f:
        json.dump(known, f)
    os.replace(temporary, path)


def look_up_all(todo, known):
    """Look up the English page of each node of `todo` ({id: (Spanish address, Spanish title)}) and keep what came of it."""
    failed = []
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=LOOKUP_WORKERS)
    futures = {pool.submit(look_up, nid, link): nid for nid, (link, _) in todo.items()}
    done, _ = concurrent.futures.wait(futures, timeout=LOOKUP_SECONDS)
    pool.shutdown(wait=False, cancel_futures=True)
    for future, nid in futures.items():
        english = None
        if future in done:
            try:
                english = future.result()
            except Exception as e:
                failed.append(f'{type(e).__name__}: {e}')
        else:
            failed.append('no answer in time')
        known[nid] = {'es': todo[nid][1]}
        if english:
            known[nid].update(title=english[0], link=english[1])
    return failed


def decide(entries, known, first, now, errors):
    """{id: (title, address)} of the entries that go out in English; what was decided is added to `known`."""
    wanted = {}
    for entry in entries:
        nid, link = node(entry), str(getattr(entry, 'link', '') or '')
        if nid and link and nid not in wanted:
            wanted[nid] = (link, str(getattr(entry, 'title', '') or ''))
    todo = {}
    for nid, (link, title) in wanted.items():
        if nid in known and known[nid].get('es') == title:
            continue
        if first:
            known[nid] = {'es': title}
        elif english_cve(link):
            known[nid] = {'es': title, 'title': title, 'link': english_cve(link)}
        else:
            todo[nid] = (link, title)
    failed = look_up_all(todo, known) if todo else []
    for nid in wanted:
        known[nid]['seen'] = now
    if failed:
        errors.append((ERROR_SOURCE, f'{len(failed)} of {len(todo)} not read, posted as before: {failed[0]}'))
    return {nid: (known[nid]['title'], known[nid]['link']) for nid in wanted if known[nid].get('link')}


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
    items = []
    from_lan = "es"
    to_lan = "en"
    if settings.TRANSLATION:
        # Install the translation package once, up front, and only when it is
        # missing. The previous code ran update_package_index() -- a network
        # fetch of the remote package index -- for every single entry, which
        # blows the module timeout once the working feeds have many entries.
        if not any(p.from_code == from_lan and p.to_code == to_lan for p in package.get_installed_packages()):
            package.update_package_index()
            packageSelection = next(filter(lambda x: x.from_code == from_lan and x.to_code == to_lan, package.get_available_packages()))
            package.install_from_path(packageSelection.download())
    english = getattr(settings, 'ENGLISH', False)
    path, known, first = None, None, False
    if english:
        path = getattr(settings, 'ENGLISH_PAGES', None) or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'certes.english.json')
        known = load_known(path)
        first = known is None
        known = known or {}
    errors = []
    entries = []
    for URL in settings.URLS:
        try:
            # The first run reads every feed in full (see "The English page of an entry").
            feed = feedutils.parse(URL, agent=AGENT, **({'etag': None, 'modified': None} if first else {}))
        except Exception as e:
            errors.append((URL, str(e)))
            continue
        entries.extend(feed.entries[:settings.ENTRIES])
    found = {}
    if english and entries:
        try:
            now = time.time()
            found = decide(entries, known, first, now, errors)
            save_known(path, known, now)
        except Exception as e:
            # Not kept, it is decided again next time, perhaps otherwise: so
            # every entry goes out as before, now and then.
            found = {}
            errors.append((ERROR_SOURCE, f'not kept, posted as before: {type(e).__name__}: {e}'))
    for entry in entries:
        try:
            title = entry.title
            link = entry.link
            nid = node(entry)
            if nid in found:
                title, link = found[nid]
            elif settings.TRANSLATION:
                title = feedutils.translated(title, translate.translate(title, from_lan, to_lan))
            target = feedutils.link_target(link)
            if not target:
                continue
            content = settings.NAME + ': [' + feedutils.link_text(title) + '](' + target + ')'
            for channel in settings.CHANNELS:
                items.append([channel, content])
        except Exception:
            # A malformed or blocked entry (e.g. an anti-bot 403 page parsed
            # as junk) must not discard the items already collected.
            continue
    return feedutils.result(items, errors)

if __name__ == "__main__":
    print(query())
