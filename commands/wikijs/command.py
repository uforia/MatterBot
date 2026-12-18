#!/usr/bin/env python3
"""What the reply shows.

The Wiki.js pages that Wiki.js's Microsoft Azure AI Search index finds for the
words given, as a table: each page's title, linked to the page, and its
description. A page is listed only when every word (defanged `[.]` read as
`.`, in any case) is in its title, description or content; at most `MAX_ROWS`
pages, in the index's order.
"""

# Note: this module assumes you're using a Microsoft Azure Search index (https://...search.windows.net)

import logging
import re
import urllib.parse

from azure.core.credentials import AzureKeyCredential
from azure.search.documents import SearchClient

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
_pkg = __package__ or Path(__file__).parent.name
def _load(module_name):
    try:
        return import_module(f".{module_name}", package=_pkg)
    except ModuleNotFoundError:
        try:
            return import_module(module_name)
        except ModuleNotFoundError:
            return None
_defaults = _load("defaults")
_settings = _load("settings")
_settings_dict = {
    k: v
    for mod in (_defaults, _settings)
    if mod
    for k, v in vars(mod).items()
    if not k.startswith("__")
}
settings = SimpleNamespace(**_settings_dict)
### Loader end, actual module functionality starts here

log = logging.getLogger('MatterBot')

_SOURCE = 'Wiki.js'
_FAILED = 'The Wiki.js search failed; see the bot log for details.'
_MARKDOWN = 'x-mb:markdown'
# The fields Wiki.js's Azure search module indexes; title, description and content are the searchable ones.
_SELECT = ['locale', 'path', 'title', 'description', 'content']
_SEARCHED = ('title', 'description', 'content')
# Wiki.js page paths: it refuses a dot, a space, a backslash and an empty segment. Locales: `en`, `pt-br`.
_PATH_RE = re.compile(r'[\w-]+(?:/[\w-]+)*')
_LOCALE_RE = re.compile(r'[A-Za-z]{2}(?:-[A-Za-z]{2})?')
_STRIP_RE = re.compile('[`|\n\r\'"]')


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _setting(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _holds(page, words):
    """Whether every word is in the page's title, description or content, in any case."""
    text = ' '.join(str(page.get(key) or '') for key in _SEARCHED).casefold()
    return all(word.casefold() in text for word in words)


def _page(page, base):
    """The page as a table row: its title, linked when its path and locale make a Wiki.js address."""
    path, locale = str(page.get('path') or ''), str(page.get('locale') or '')
    title = _plain(page.get('title') or path or 'untitled', 80)
    if title and _PATH_RE.fullmatch(path):
        prefix = locale.lower() + '/' if _LOCALE_RE.fullmatch(locale) else ''
        address = base + '/' + prefix + urllib.parse.quote(path, safe='/')
        link = {'name': 'Page', 'value': f"[`{title}`]({address})", 'stixtype': _MARKDOWN}
    else:
        link = {'name': 'Page', 'value': page.get('title') or path}
    return {'fields': [link, {'name': 'Description', 'value': page.get('description') or ''}]}


def process(command, channel, username, params, files, conn):
    if not params:
        return _text('Please give the words to search the wiki for, such as `phishing playbook`.')
    for name in ('APIENDPOINT', 'INDEX', 'APIKEY', 'WIKIURL'):
        value = getattr(settings, name, '')
        if not isinstance(value, str) or not value or value.startswith('<'):
            return _text(f"Wiki.js search is not configured. Set `{name}` in `settings.py`.")
    words = [param.replace('[.]', '.') for param in params]
    asked = _plain(' '.join(words))
    try:
        client = SearchClient(endpoint=settings.APIENDPOINT, index_name=settings.INDEX,
                              credential=AzureKeyCredential(settings.APIKEY))
        # Every word must match; the index answers with at most 50 pages, as Wiki.js's own search does.
        results = client.search(search_text=' '.join(words), search_mode='all', select=_SELECT, top=50)
        pages = [page for page in results if isinstance(page, dict) and _holds(page, words)]
    except Exception:
        log.exception("wikijs search failed")
        return _text(_FAILED)
    if not pages:
        return _text(f"Wiki.js search for `{asked}` returned no results.")
    most = _setting('MAX_ROWS', 20)
    shown = pages[:most]
    count = f"{len(shown)} of {len(pages)}" if len(pages) > most else str(len(pages))
    base = settings.WIKIURL.rstrip('/')
    return {'source': _SOURCE, 'responses': [{
        'preamble': f"Wiki.js pages holding every word of `{asked}` ({count}):",
        'records': [_page(page, base) for page in shown],
        'render': 'table',
    }]}
