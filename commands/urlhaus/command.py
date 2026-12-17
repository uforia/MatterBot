#!/usr/bin/env python3
"""What the reply shows.

A URL as a card; a payload hash as a table of the URLs that served it (at most
`MAX_URLS`), each URLhaus page a link.
"""

import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging
from commands import cmdutils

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

# The payload lookup takes an MD5 or a SHA256 hash, not a SHA1 (https://urlhaus-api.abuse.ch/).
_HASH = re.compile(r'[A-Fa-f0-9]{32}|[A-Fa-f0-9]{64}')
_FORMS = {32: 'md5_hash', 64: 'sha256_hash'}
_URL = re.compile(r'[hH][tT][tT][pP][sS]?://\S+')
# Answers for an IoC URLhaus does not have: @ioc asks it about every URL and hash, so these get no reply.
_NOT_FOUND = ('no_results', 'hash_not_found')
_MARKDOWN = 'x-mb:markdown'


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _field(name, value, stixtype=None):
    field = {'name': name, 'value': value}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _reference(ident, url):
    """The link to URLhaus's own page: only for a numeric ID and a plain web address; else the ID as data."""
    if re.fullmatch(r'\d+', str(ident)) and re.fullmatch(r'https?://[^\s()\[\]<>`|]+', str(url)):
        return _field('Reference', f"[URLhaus ID {ident}]({url})", _MARKDOWN)
    return _field('Reference', f"URLhaus ID {ident}")


def _strings(values, key=None):
    """The unique, non-empty values (or each item's `key`), in their order."""
    seen = []
    for value in values if isinstance(values, list) else []:
        value = value.get(key) if key and isinstance(value, dict) else value
        if value not in (None, '') and not isinstance(value, (dict, list)) and str(value) not in seen:
            seen.append(str(value))
    return seen


def _url_section(answer):
    fields = [
        _field('Threat', answer.get('threat') or '-'),
        _field('Status', answer.get('url_status') or '-'),
        _field('Host', answer.get('host') or '-'),
        _field('Date Added', answer.get('date_added') or '-'),
        _field('Tags', ', '.join(_strings(answer.get('tags'))) or '-'),
        _field('Payloads', ', '.join(_strings(answer.get('payloads'), 'filename')) or '-'),
        _reference(answer.get('id'), answer.get('urlhaus_reference')),
    ]
    tone = 'danger' if answer.get('url_status') == 'online' else 'warning'
    return {'records': [{'fields': fields}], 'tone': tone}


def _hash_section(answer, limit):
    urls = [url for url in answer.get('urls') or [] if isinstance(url, dict)] if isinstance(answer.get('urls'), list) else []
    records = [{'fields': [
        _field('URL', url.get('url') or '-'),
        _field('Status', url.get('url_status') or '-'),
        _field('File Name', url.get('filename') or '-'),
        _field('First Seen', url.get('firstseen') or '-'),
        _reference(url.get('url_id'), url.get('urlhaus_reference')),
    ]} for url in urls[:limit]]
    section = {'records': records, 'render': 'table', 'tone': 'danger'}
    if len(urls) > limit:
        section['raw_markdown'] = f"_…and {len(urls) - limit} more URLs: see URLhaus._"
    file_type, signature = answer.get('file_type'), answer.get('signature')
    about = ', '.join(f"{name} `{_cell(value)}`" for name, value in (('file type', file_type), ('signature', signature)) if value)
    return section, len(urls), about


def _reply(text):
    return {'messages': [{'text': text}]}


@cmdutils.handles(cmdutils.MD5, cmdutils.SHA256, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    query = str(params[0]).strip().replace('[', '').replace(']', '').replace('hxxp', 'http') if params else ''
    if _HASH.fullmatch(query):
        endpoint, data = settings.APIURL['urlhaus']['payload'], {_FORMS[len(query)]: query}
    elif _URL.fullmatch(query):
        endpoint, data = settings.APIURL['urlhaus']['url'], {'url': query}
    else:
        return {'messages': []}
    key = str(settings.APIURL['urlhaus'].get('key') or '')
    if not key or key.startswith('<'):
        return _reply('URLhaus is not configured. Set `key` in `settings.py`.')
    shown = f"`{_cell(query)}`"
    # The body is form data; `requests` sets that Content-Type itself.
    headers = {'Auth-Key': key}
    try:
        with requests.post(endpoint, data=data, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                answer = None
        if status in (401, 403):
            return _reply(f"URLhaus refused the key (HTTP {status}).")
        if status == 429:
            return _reply("URLhaus: rate-limited (HTTP 429).")
        if not isinstance(answer, dict):
            return _reply(f"URLhaus sent no JSON for {shown} (HTTP {status}).")
        state = answer.get('query_status')
        if state in _NOT_FOUND:
            return {'messages': []}
        if state is None:
            return _reply(f"URLhaus answered HTTP {status} to the lookup of {shown}, without a query status.")
        if state != 'ok':
            return _reply(f"URLhaus answered `{_cell(state)}` for {shown} (HTTP {status}).")
        if 'url' in data:
            section = _url_section(answer)
            section['preamble'] = f"URLhaus search for {shown}:"
        else:
            limit = max(1, int(getattr(settings, 'MAX_URLS', 10)))
            section, count, about = _hash_section(answer, limit)
            if not count:
                return _reply(f"URLhaus knows {shown} but sent no URLs for it.")
            what = f" ({about})" if about else ''
            section['preamble'] = f"URLhaus search for {shown}{what}: {count} URL(s) that served it:"
        return {'source': 'URLhaus', 'responses': [section]}
    except Exception:
        log.exception("urlhaus module error")
        return _reply('The URLhaus lookup failed; see the bot log for details.')
