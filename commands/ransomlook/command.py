#!/usr/bin/env python3
"""What the reply shows.

`group` and `market`: what RansomLook says of it, a table of its sites
(address typed, title, whether it is up, last update), a table of its last
posts (the count asked, `LIMIT` by default, at most 100) and the sites'
screenshots as uploads (at most 10). `groups` and `markets`: the names, `WIDTH`
to a row. `posts`: the newest posts (the count asked, at most 100) with a link
to each screenshot; with a word, those of the newest 100 whose group, title or
description holds it.
"""

import base64
import binascii
import logging
import re
import requests
import urllib.parse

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

QUERYTYPES = ('group', 'groups', 'market', 'markets', 'posts')
HEADERS = {
    'accept': 'application/json',
    'User-Agent': 'MatterBot RansomLook.io API integration',
}
_SOURCE = 'RansomLook'
_STRIP_RE = re.compile('[`|\n\r\'"]')
_BREAK_RE = re.compile(r'<br\s*/?>', re.IGNORECASE)
_COUNT_RE = re.compile(r'^\d{1,6}$')
# A post's screenshot is a path RansomLook serves from its site: screenshots/<group>/<file>.png.
_SCREEN_RE = re.compile(r'^screenshots/[^\x00-\x1f\x7f\\?#]+\.png$')
_FILENAME_RE = re.compile(r'[^\w.-]+')
_NEWEST = 100       # RansomLook's own default for `recent`
_SCREENSHOTS = 10
_CANDIDATES = 20
_FAILED = 'The RansomLook lookup failed; see the bot log for details.'


class _Unanswered(Exception):
    """RansomLook answered with something other than 200."""


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _trim(value, n):
    s = '' if value is None else str(value)
    return s if len(s) <= n else s[:n - 1].rstrip() + '…'


def _setting(name, default, most):
    try:
        return max(1, min(most, int(getattr(settings, name, default))))
    except (TypeError, ValueError):
        return default


def _answer(path):
    """The API's answer, or _Unanswered: an error page is HTML and has no JSON to read."""
    url = settings.APIURL['ransomlook']['url'].rstrip('/') + '/' + path
    with requests.get(url=url, headers=HEADERS, timeout=(10, 30)) as response:
        if response.status_code != 200:
            raise _Unanswered(response.status_code)
        return response.json()


def _matches(query, names):
    """The names that contain the query; the one that equals it, if there is one."""
    if not isinstance(names, list):
        return []
    wanted = query.lower()
    found = [name for name in names if isinstance(name, str) and wanted in name.lower()]
    exact = [name for name in found if name.lower() == wanted]
    return exact or found


def _split(words, alone):
    """(the words, the count): a last word that is a number is the count, unless it is the only word and not alone."""
    if words and _COUNT_RE.match(words[-1]) and (alone or len(words) > 1):
        return words[:-1], max(1, min(_NEWEST, int(words[-1])))
    return words, _setting('LIMIT', 10, _NEWEST)


def _screen_link(screen):
    """A link to a post's screenshot on RansomLook's site, or '' for a path that is not one."""
    if not isinstance(screen, str) or not _SCREEN_RE.match(screen) or '..' in screen.split('/'):
        return ''
    site = settings.APIURL['ransomlook']['url'].rstrip('/')
    site = site[:-len('/api')] if site.endswith('/api') else site
    return '[screenshot](%s/%s)' % (site, urllib.parse.quote(screen, safe='/'))


def _post_records(posts, with_group):
    records = []
    for post in posts:
        fields = [{'name': 'Discovered', 'value': post.get('discovered')}]
        if with_group:
            fields.append({'name': 'Group', 'value': post.get('group_name')})
        fields += [{'name': 'Title', 'value': _trim(post.get('post_title'), 120)},
                   {'name': 'Description', 'value': _trim(post.get('description'), 200)},
                   {'name': 'Screenshot', 'value': _screen_link(post.get('screen')), 'stixtype': 'x-mb:markdown'}]
        records.append({'fields': fields})
    return records


def _screenshot(name, location):
    """A site's screenshot as an upload, or None: RansomLook sends it as base64."""
    screen = location.get('screen')
    if not isinstance(screen, str) or not screen:
        return None
    try:
        png = base64.b64decode(screen, validate=True)
    except (binascii.Error, ValueError):
        log.warning("ransomlook: a screenshot of %s is not base64", name)
        return None
    day = str(location.get('lastscrape') or '').split(' ')[0]
    # Named after the name that was looked up, the site and the day it was taken.
    return {'filename': _FILENAME_RE.sub('_', '%s-%s-%s' % (name, location.get('fqdn'), day)) + '.png', 'bytes': png}


def _sites(name, locations):
    records, uploads = [], []
    for location in locations:
        available = location.get('available')
        records.append({'fields': [
            {'name': 'Address', 'value': location.get('fqdn'), 'stixtype': 'domain-name'},
            {'name': 'Title', 'value': _trim(location.get('title'), 80)},
            {'name': 'Up', 'value': '' if available is None else ('yes' if available else 'no')},
            {'name': 'Last update', 'value': location.get('updated')},
        ]})
        upload = _screenshot(name, location)
        if upload and len(uploads) < _SCREENSHOTS:
            uploads.append(upload)
    return records, uploads


def _record(kind, query, limit):
    """A group or a market: what RansomLook says of it, its sites and its last posts."""
    plural = kind + 's'
    if not query:
        return _text('Please specify a (partial) %s name to query!' % kind)
    quoted = _plain(query)
    candidates = _matches(query, _answer(plural))
    if not candidates:
        return _text(f"No {kind} matches `{quoted}`. `@ransomlook {plural}` lists them all.")
    if len(candidates) > 1:
        listed = ', '.join('`%s`' % _plain(candidate) for candidate in candidates[:_CANDIDATES])
        more = '' if len(candidates) <= _CANDIDATES else ' and %d more' % (len(candidates) - _CANDIDATES)
        return _text(f"Please be more specific, as multiple {plural} match your query: {listed}{more}")
    name = candidates[0]
    shown = _plain(name)
    answer = _answer('%s/%s' % (kind, urllib.parse.quote(name, safe='')))
    # RansomLook answers [record, posts], the posts newest first.
    record = answer[0] if isinstance(answer, list) and answer and isinstance(answer[0], dict) else None
    if not record:
        return _text(f"RansomLook has no details of the {kind} `{shown}`.")
    posts = answer[1] if len(answer) > 1 and isinstance(answer[1], list) else []
    posts = [post for post in posts if isinstance(post, dict)]
    locations = record.get('locations') if isinstance(record.get('locations'), list) else []
    locations = [location for location in locations if isinstance(location, dict)]
    meta = _BREAK_RE.sub(' / ', str(record.get('meta') or '')).strip()
    responses = [{'preamble': f"RansomLook {kind} `{shown}`:", 'render': 'kv', 'records': [{'fields': [
        {'name': kind.capitalize(), 'value': name},
        {'name': 'Description', 'value': _trim(meta, 500)},
        {'name': 'Sites', 'value': len(locations)},
        {'name': 'Posts', 'value': len(posts)},
    ]}]}]
    sites, uploads = _sites(name, locations)
    if sites:
        responses.append({'paragraph': 'Sites', 'records': sites, 'render': 'table'})
    if posts:
        cut = '' if len(posts) <= limit else ', the last %d' % limit
        responses.append({'paragraph': 'Posts (%d%s)' % (len(posts), cut),
                          'records': _post_records(posts[:limit], False), 'render': 'table'})
    result = {'source': _SOURCE, 'responses': responses}
    if uploads:
        result['uploads'] = uploads
    return result


def _names(plural):
    answer = _answer(plural)
    names = sorted((name for name in answer if isinstance(name, str)), key=str.lower) if isinstance(answer, list) else []
    if not names:
        return _text('RansomLook lists no %s.' % plural)
    width = min(len(names), _setting('WIDTH', 6, 12))
    label = plural[:-1].capitalize()
    records = [{'fields': [{'name': label, 'value': row[column] if column < len(row) else ''} for column in range(width)]}
               for row in (names[start:start + width] for start in range(0, len(names), width))]
    return {'source': _SOURCE, 'responses': [{
        'preamble': 'RansomLook tracks %d %s.' % (len(names), plural), 'records': records, 'render': 'table'}]}


def _holds(post, word):
    return any(word in str(post.get(key) or '').lower() for key in ('group_name', 'post_title', 'description'))


def _recent(word, limit):
    """The newest posts; with a word, those of the newest _NEWEST that hold it."""
    asked = _NEWEST if word else limit
    answer = _answer('recent/%d' % asked)
    posts = [post for post in answer if isinstance(post, dict)] if isinstance(answer, list) else []
    quoted = _plain(word)
    if word:
        posts = [post for post in posts if _holds(post, word.lower())]
    if not posts:
        return _text(f"None of the newest {asked} RansomLook posts holds `{quoted}`." if word
                     else 'RansomLook has no recent posts.')
    if word:
        cut = '' if len(posts) <= limit else '; the first %d' % limit
        preamble = f"{len(posts)} of the newest {asked} RansomLook posts hold `{quoted}`{cut}:"
    else:
        preamble = 'The newest %d RansomLook posts:' % min(len(posts), limit)
    return {'source': _SOURCE, 'responses': [{
        'preamble': preamble, 'records': _post_records(posts[:limit], True), 'render': 'table'}]}


def process(command, channel, username, params, files, conn):
    querytype = params[0].strip().lower() if params else ''
    if querytype not in QUERYTYPES:
        return _text('Please specify one of `%s`!' % '`, `'.join(QUERYTYPES))
    words = [word for word in params[1:] if word.strip()]
    try:
        if querytype in ('groups', 'markets'):
            return _names(querytype)
        if querytype == 'posts':
            words, limit = _split(words, True)
            return _recent(' '.join(words), limit)
        words, limit = _split(words, False)
        return _record(querytype, ' '.join(words), limit)
    except _Unanswered as unanswered:
        return _text(f"RansomLook did not answer the lookup (HTTP {int(unanswered.args[0])}).")
    except Exception:
        log.exception("ransomlook module error")
        return _text(_FAILED)
