#!/usr/bin/env python3
"""What the reply shows.

Search results as a table, newest first, the highlights as `x-mb:markdown` with
the document's text in code spans; each result's document attached; uploads as
a table.
"""

import datetime
import re
import requests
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

_AGENT = 'MatterBot integration for Docspell v0.1'
# Docspell's query language reserves these characters (and the space); each is searched for as itself.
_RESERVED = r"""? & | ! { } [ ] ( ) ^ ~ * : \ " ' + -"""
# Taken out of a highlighted line, and of the search terms, before the terms are found in it.
_STRIP = re.compile(r'[|`\r\n\'"]')
_FAR_APART = '*Search terms too far apart to show in highlight*'


def getToken():
    auth = {
        'account': settings.APIURL['docspell']['username'],
        'password': settings.APIURL['docspell']['password'],
        'rememberMe': True,
    }
    headers = {'Content-Type': settings.CONTENTTYPE, 'User-Agent': _AGENT}
    try:
        url = f"{settings.APIURL['docspell']['url']}/open/auth/login"
        with requests.post(url, headers=headers, json=auth, timeout=(10, 30)) as response:
            answer = response.json()
            if isinstance(answer, dict) and 'token' in answer and 'validMs' in answer:
                return answer['token']
            return None
    except Exception:
        return None


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _highlight(text):
    """A line of document text in code spans. Docspell marks each match with `**`: the
    matches stay in bold, around their own code span, so no text of the document is Markdown."""
    parts = [(i % 2, _cell(part).strip()) for i, part in enumerate(str(text).split('**'))]
    return ' '.join(('**`%s`**' if match else '`%s`') % part for match, part in parts if part)


def _snippet(line, keywords):
    """The part of a highlighted line around the search terms, or around the first of them."""
    line = _STRIP.sub(' ', str(line))
    first = keywords
    for operator in (' AND ', ' OR ', ' && ', ' || '):
        first = first.split(operator)[0]
    for terms in (keywords, first):
        found = re.findall('.{0,%d}%s.{0,%d}' % (int(settings.PREAMBLE), re.escape(terms), int(settings.POSTAMBLE)),
                           line, re.IGNORECASE)
        if found:
            return _highlight('... ' + found[0] + ' ...')
    return _FAR_APART


def _highlights(item, keywords):
    lines = [_snippet(line, keywords)
             for highlight in item.get('highlighting') or [] if isinstance(highlight, dict)
             for line in highlight.get('lines') or []]
    return ' --- '.join(lines) or '*N/A*'


def _date(value):
    try:
        return datetime.datetime.fromtimestamp(float(value) / 1000.0, datetime.timezone.utc).strftime('%Y/%m/%d')
    except (TypeError, ValueError, OverflowError, OSError):
        return ''


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _download(attachment, name, token):
    """The attachment's file, for an attachment ID that is one; None when Docspell does not send it."""
    ident = str(attachment.get('id', ''))
    if not re.fullmatch(r'[A-Za-z0-9_-]+', ident):
        return None
    url = f"{settings.APIURL['docspell']['url']}/sec/attachment/{ident}"
    with requests.get(url=url, headers={'User-Agent': _AGENT, 'X-Docspell-Auth': f"{token}"}, timeout=(10, 30)) as download:
        if download.status_code != 200:
            return None
        filename = re.sub(r'[\\/\x00-\x1f]', '_', str(name)).strip() or 'document'
        return {'filename': filename, 'bytes': download.content}


def _search(params, token):
    terms = ' '.join(str(param) for param in params)
    if not terms.strip():
        return {'messages': [{'text': 'Give `@ds search` something to search for.'}]}
    shown = f"`{_cell(terms)}`"
    escaped = ''.join(f"\\{char}" if char in _RESERVED else char for char in terms)
    headers = {'Content-Type': settings.CONTENTTYPE, 'User-Agent': _AGENT, 'X-Docspell-Auth': f"{token}"}
    # Encoded whole: in the URL as it is, an & or a # in the terms would end the query.
    query = urllib.parse.quote(f'content:"{escaped}"', safe='')
    url = f"{settings.APIURL['docspell']['url']}/sec/item/search?q={query}&withDetails=True"
    with requests.get(url=url, headers=headers, timeout=(10, 30)) as response:
        status = response.status_code
        try:
            answer = response.json()
        except ValueError:
            answer = None
    if status != 200:
        return {'messages': [{'text': f"{settings.NAME} answered HTTP {status} to the search for {shown}."}]}
    groups = answer.get('groups') if isinstance(answer, dict) else None
    if not isinstance(groups, list):
        return {'messages': [{'text': f"{settings.NAME} sent no search results for {shown}."}]}
    items = [item for group in groups if isinstance(group, dict)
             for item in group.get('items') or [] if isinstance(item, dict)]
    if not items:
        return {'messages': [{'text': f"{settings.NAME} found nothing for {shown}."}]}
    items.sort(key=lambda item: _number(item.get('date')), reverse=True)
    limit = max(1, int(getattr(settings, 'MAXRESULTS', 10)))
    keywords = _STRIP.sub('', terms)
    records, uploads = [], []
    for item in items[:limit]:
        attachment = next((a for a in item.get('attachments') or [] if isinstance(a, dict)), None)
        records.append({'fields': [
            {'name': 'Date', 'value': _date(item.get('date'))},
            {'name': 'Name', 'value': str(item.get('name', ''))},
            {'name': 'Pages', 'value': attachment.get('pageCount', '-') if attachment else '-'},
            {'name': 'Highlights', 'value': _highlights(item, keywords), 'stixtype': 'x-mb:markdown'},
        ]})
        upload = _download(attachment, item.get('name', ''), token) if attachment else None
        if upload and upload not in uploads:
            uploads.append(upload)
    attached = ', with their documents attached' if uploads else ''
    section = {'preamble': f"{settings.NAME} search results for {shown}{attached}:", 'render': 'table', 'records': records}
    if len(items) > limit:
        section['raw_markdown'] = f"_The first {limit} of {len(items)} results; refine the search for the rest._"
    result = {'source': settings.NAME, 'responses': [section]}
    if uploads:
        result['uploads'] = uploads
    return result


def _upload(files, token, conn):
    if not files:
        return {'messages': [{'text': "You need to include at least one (1) attachment to be uploaded to the collective."}]}
    if not str(settings.APIURL['docspell']['username']).split('/')[0]:
        return {'messages': [{'text': "There are problems with the credentials configuration, please resolve these first and then try again."}]}
    url = f"{settings.APIURL['docspell']['url']}/sec/upload/item"
    records = []
    for file in files:
        content = conn.files.get_file(file['id']).content
        with requests.post(url=url, headers={'X-Docspell-Auth': f"{token}"},
                           files={'file': (file['name'], content, file['mime_type'])}, timeout=(10, 30)) as response:
            stored = response.status_code in (200, 201)
        records.append({'fields': [
            {'name': 'Status', 'value': ':white_check_mark:' if stored else ':x:', 'stixtype': 'x-mb:markdown'},
            {'name': 'Name', 'value': file['name']},
            {'name': 'Size', 'value': file['size']},
            {'name': 'MIME', 'value': file['mime_type']},
        ]})
    return {'source': settings.NAME, 'responses': [{'preamble': f"{settings.NAME} uploads:", 'render': 'table', 'records': records}]}


def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}
    querytype = params[0] if params[0] in ('search', 'upload') else 'search'
    if querytype == params[0]:
        params = params[1:]
    try:
        token = getToken()
        if not token:
            return {'messages': [{'text': "An error occurred acquiring a Docspell auth token. Check your settings and try again."}]}
        if querytype == 'upload':
            return _upload(files, token, conn)
        return _search(params, token)
    except Exception:
        log.exception("docspell module error")
        return {'messages': [{'text': 'The Docspell request failed; see the bot log for details.'}]}
