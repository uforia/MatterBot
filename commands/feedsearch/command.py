#!/usr/bin/env python3
"""What the reply shows.

The feed posts that mention the value as a table, newest first, at most
`RESULTS`: the date sent, the feed, the post's first line with its links
reduced to their text, whether the post or its article names the value, and a
link (`x-mb:markdown`) only for an http(s) address, percent-encoded so that it
cannot leave its cell; a note that a value from an article is what its author
wrote.
"""

from commands import cmdutils
import feedstore
import re
import time
import urllib.parse

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging

log = logging.getLogger('MatterBot')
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

# Written by this module, so rendered as Markdown; everything else is the feed's.
_MARKDOWN = 'x-mb:markdown'
_USAGE = ('Feed search: give one indicator (an IP address, a domain, a URL or a hash), CVE '
          'identifier (`CVE-2021-44228`) or ATT&CK technique (`T1059`, `T1059.001`).')
_FROM_ARTICLE = ('Found in the article: the post links to an article that names it. That is '
                 'what the article\'s author wrote, not a finding of ours.')
_UNAVAILABLE = {
    'off': 'Feed search: the feed store is switched off (Modules.feedstore).',
    'empty': 'Feed search: no feed post has been stored yet.',
}
_UNREADABLE = 'Feed search: the feed store cannot be read; see the bot log.'
_LINK_RE = re.compile(r'\[([^\]]*)\]\([^)]*\)')
_TITLE_LENGTH = 120
# Percent-encoded in a link, so that the feed's URL cannot close it, open
# another one or leave its table cell: ( ) [ ] < > | ` and white space.
_URL_SAFE = ":/?#@!$&'*+,;=%-._~"


# What the feed store holds (see feedstore and feedarticles).
@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1,
                  cmdutils.SHA256, cmdutils.CVE, cmdutils.TECHNIQUE)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    value, kind = cmdutils.classify(params[0]) if params else (None, None)
    if kind not in process.accepts:
        return {'messages': [{'text': _USAGE}]}
    # The form the store keeps it in: an article may write an address or a host in capitals.
    value = feedstore.canonical(value, kind)
    try:
        posts, total = feedstore.search(value, limit=settings.RESULTS)
    except feedstore.Unavailable as unavailable:
        if unavailable.reason not in _UNAVAILABLE:
            log.error(f'feedsearch: {unavailable}')
        return {'messages': [{'text': _UNAVAILABLE.get(unavailable.reason, _UNREADABLE)}]}
    days = feedstore.configured_days()
    if not posts:
        return {'messages': [{'text': f'Feed search: no feed post of the last {days} days mentions `{_code(value)}`.'}]}
    more = f'; the {len(posts)} newest' if total > len(posts) else ''
    preamble = f'{total} feed post(s) of the last {days} days mention `{_code(value)}`{more}:'
    if any(post.get('origin') == 'article' for post in posts):
        preamble += f'\n\n{_FROM_ARTICLE}'
    return {
        'source': 'Feed search',
        'responses': [{
            'preamble': preamble,
            'records': [_record(post) for post in posts],
            'render': 'table',
        }],
    }


def _record(post):
    return {'fields': [
        {'name': 'Sent', 'value': time.strftime('%Y-%m-%d', time.gmtime(post['ts']))},
        {'name': 'Feed', 'value': post['module']},
        {'name': 'Post', 'value': _title(post['text'])},
        {'name': 'Found in', 'value': 'the article' if post.get('origin') == 'article' else 'the post'},
        {'name': 'Link', 'value': _link(post['link']), 'stixtype': _MARKDOWN},
    ]}


def _code(value):
    # A URL can hold a backtick; the preamble is Markdown the module writes.
    return str(value).replace('`', '%60').replace('\n', '%0A').replace('\r', '%0D')


def _title(text):
    """The post's first line, its links reduced to their text."""
    line = next((line.strip() for line in str(text).splitlines() if line.strip()), '')
    line = _LINK_RE.sub(r'\1', line).strip('*_> ')
    return line if len(line) <= _TITLE_LENGTH else line[:_TITLE_LENGTH - 1] + '…'


def _link(url):
    if not isinstance(url, str):
        return '-'
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return '-'
    if parts.scheme not in ('http', 'https') or not parts.netloc:
        return '-'
    return f'[open]({urllib.parse.quote(url, safe=_URL_SAFE)})'
