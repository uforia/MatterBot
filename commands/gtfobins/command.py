#!/usr/bin/env python3
"""What the reply shows.

The executable as one record (the name it is an alias of, GTFOBins' note, its
functions, and a link to its page only for a name of letters, digits and
`._+-`); its commands as a table, a row per example and one more for every
context with a command of its own, on one line each, with a note when a command
has backticks the code span cannot show. Under `@ioc` it posts nothing unless
it has a match.
"""

import json
import os
import re
import requests
from urllib.parse import quote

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

_STRIP_RE = re.compile('[ `\n\r\'\"]')
_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$')
_PAGE = 'https://gtfobins.org/gtfobins/'
# The bind every lookup module shares. A lookup through it is not a question to
# GTFOBins in particular, so the module only answers there when it has a match.
_SHARED_BIND = '@ioc'
_NOTHING = {'messages': []}
# A code span cannot hold a backtick, so the renderer drops it. Say so: without it the command is a different one.
_BACKTICKS = 'This command has backticks that are not shown here; the page has the exact text.'


def _text(text):
    return {'messages': [{'text': text}]}


def _field(name, value, stixtype=None):
    field = {'name': name, 'value': value}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _usable(index):
    """The layout of gtfobins.org/api.json: executables, with the function and context labels beside them."""
    return isinstance(index, dict) and isinstance(index.get('executables'), dict) and bool(index['executables'])


def _read_cache():
    """The cached index, or None when there is none or it is not in the layout this module reads."""
    try:
        with open(settings.CACHE, 'r') as f:
            index = json.load(f)
    except (OSError, ValueError):
        return None
    return index if _usable(index) else None


def _download():
    """Fetch the index and cache it. None, and the cache untouched, when the answer is not the index."""
    headers = {'Content-Type': settings.CONTENTTYPE}
    url = settings.APIURL['gtfobins']['url']
    with requests.get(url, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
        if response.status_code != 200:
            log.error("gtfobins: %s answered HTTP %s", url, response.status_code)
            return None
        try:
            index = response.json()
        except Exception:
            log.error("gtfobins: %s did not answer with JSON", url)
            return None
    if not _usable(index):
        log.error("gtfobins: %s did not answer with an index of executables", url)
        return None
    partial = f'{settings.CACHE}.tmp'
    with open(partial, mode='w') as f:
        json.dump(index, f)
    os.replace(partial, settings.CACHE)
    return index


def _find(executables, query):
    """(name as GTFOBins spells it, the name it is an alias of, entry); three times None when it is not there."""
    name = query if query in executables else next((n for n in executables if n.lower() == query.lower()), None)
    entry = executables.get(name)
    alias = entry.get('alias') if isinstance(entry, dict) else None
    if alias:
        target = executables.get(alias)
        return (name, alias, target) if isinstance(target, dict) else (None, None, None)
    return (name, None, entry) if isinstance(entry, dict) else (None, None, None)


def _label(labels, key):
    label = labels.get(key) if isinstance(labels, dict) else None
    label = label.get('label') if isinstance(label, dict) else None
    return label if isinstance(label, str) and label else str(key)


def _code(text):
    # One line, and a pipe that cannot end a table cell. The page has the exact text.
    return str(text).replace('|', '¦').replace('\r', '').replace('\n', '; ').strip('; ')


def _context(labels, key, detail):
    label = _label(labels, key)
    needed = detail.get('list') if isinstance(detail, dict) else None
    if isinstance(needed, list) and needed:
        label += ' (%s)' % ', '.join(str(item) for item in needed)
    return label


def _example_records(function, example, context_labels):
    """One row for the example, and one more for every context that has a command of its own."""
    contexts = example.get('contexts') if isinstance(example.get('contexts'), dict) else {}
    notes = []
    if example.get('version'):
        notes.append('%s version.' % example['version'])
    if example.get('from'):
        notes.append('Inherits the functions of %s.' % example['from'])
    comment = [str(example['comment'])] if example.get('comment') else []
    shared, own = [], []
    for key, detail in contexts.items():
        detail = detail if isinstance(detail, dict) else {}
        code = detail.get('code')
        if (code and code != example.get('code')) or detail.get('comment'):
            own.append((key, detail))
        else:
            shared.append(_context(context_labels, key, detail))
    rows = []
    if shared or not own:
        rows.append((', '.join(shared), example.get('code') or '', notes + comment))
    for key, detail in own:
        # A context's own comment stands in for the example's: upstream repeats the text with the changes in it.
        said = [str(detail['comment'])] if detail.get('comment') else comment
        rows.append((_context(context_labels, key, detail), detail.get('code') or example.get('code') or '', notes + said))
    return [{'fields': [
        _field('Function', function),
        _field('Context', context),
        _field('Command', _code(code)),
        _field('Note', ' '.join(note + ([_BACKTICKS] if '`' in code else []))),
    ]} for context, code, note in rows]


def _answer(index, query):
    name, alias, entry = _find(index['executables'], query)
    if not name:
        return None
    functions = entry.get('functions') if isinstance(entry.get('functions'), dict) else {}
    function_labels, context_labels = index.get('functions'), index.get('contexts')
    summary = [_field('Executable', name)]
    if alias:
        summary.append(_field('Alias of', alias))
    if entry.get('comment'):
        summary.append(_field('Note', str(entry['comment'])))
    if functions:
        summary.append(_field('Functions', ', '.join(_label(function_labels, key) for key in functions)))
    page = alias or name
    if _NAME_RE.match(page):
        summary.append(_field('Page', '[GTFOBins: %s](%s%s/)' % (page, _PAGE, quote(page, safe='')), 'x-mb:markdown'))
    responses = [{'records': [{'fields': summary}], 'render': 'kv'}]
    records = []
    for key, examples in functions.items():
        for example in examples if isinstance(examples, list) else ():
            if isinstance(example, dict):
                records.extend(_example_records(_label(function_labels, key), example, context_labels))
    if records:
        responses.append({'paragraph': 'Commands', 'records': records, 'render': 'table'})
    return {'source': 'GTFOBins', 'responses': responses}


def process(command, channel, username, params, files, conn):
    if not params:
        return _NOTHING
    query = _STRIP_RE.sub('', params[0])
    if not query:
        return _NOTHING
    quiet = command == _SHARED_BIND
    rebuild = query == 'rebuildcache'
    try:
        index = None if rebuild else _read_cache()
        if index is None:
            index = _download()
        if index is None:
            if quiet and not rebuild:
                return _NOTHING
            return _text('The GTFOBins index could not be downloaded; see the bot log for details.')
        if rebuild:
            return _text('GTFOBins cache rebuilt: %d executables.' % len(index['executables']))
        answer = _answer(index, query)
        if answer:
            return answer
        return _NOTHING if quiet else _text('`%s` is not in GTFOBins.' % query[:64])
    except Exception:
        log.exception("gtfobins module error")
        return _NOTHING if quiet else _text('The GTFOBins lookup failed; see the bot log for details.')
