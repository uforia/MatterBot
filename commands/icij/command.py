#!/usr/bin/env python3
"""What the reply shows.

Several matches as a table, the API's order: name, type, source, score, a link
only for a node id of digits; the note that a listing is not evidence of
wrongdoing.
"""

import re
import requests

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

MAX_QUERY = 200
FAILED = 'Failed ICIJ Offshore Leaks lookup, try again later ...'
# The node id goes into a bare link, so it must be digits only.
_NODE_ID_RE = re.compile(r'[0-9]{1,20}')

_MARKDOWN = 'x-mb:markdown'


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _text(text):
    return {'messages': [{'text': text}]}


def _record(result):
    """One record for a match, or None when the match has no usable name."""
    if not isinstance(result, dict) or not result.get('name'):
        return None
    types = result.get('types')
    kinds = [t['name'] for t in types if isinstance(t, dict) and t.get('name')] if isinstance(types, list) else []
    score = result.get('score')
    score = f'{score:.0f}' if isinstance(score, (int, float)) and not isinstance(score, bool) else '-'
    node = str(result.get('id') or '')
    # The node id goes into a link, so it must be digits only.
    link = _NODE_ID_RE.fullmatch(node)
    return {'fields': [
        {'name': 'Name', 'value': result['name']},
        {'name': 'Type', 'value': ', '.join(map(str, kinds)) or '-'},
        {'name': 'Source', 'value': result.get('description') or '-'},
        {'name': 'Score', 'value': score},
        {'name': 'Link', 'value': f"[{node}]({settings.APIURL['icij']['node']}{node})" if link else '-',
         **({'stixtype': _MARKDOWN} if link else {})}]}


def process(command, channel, username, params, files, conn):
    query = ' '.join(params).strip() if params else ''
    if not query:
        return _text('You must specify a name to search for!')
    if len(query) > MAX_QUERY:
        return _text(f'That name is too long (at most {MAX_QUERY} characters).')
    headers = {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': 'MatterBot integration for ICIJ Offshore Leaks v1.0',
    }
    try:
        body = {'query': query, 'limit': settings.LIMIT}
        with requests.post(settings.APIURL['icij']['url'], json=body, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
            if response.status_code == 429:
                return _text('ICIJ Offshore Leaks lookup limit reached, try again later ...')
            # A search answers 201; a 200 is accepted as well.
            if response.status_code not in (200, 201):
                return _text(FAILED)
            json_response = response.json()
        # "No match" is only said for an answer that carries a result list.
        if not isinstance(json_response, dict) or not isinstance(json_response.get('result'), list):
            return _text(FAILED)
        shown = _cell(query)
        records = [record for record in map(_record, json_response['result'][:settings.LIMIT]) if record]
        if not records:
            return _text(f'No match in the ICIJ Offshore Leaks Database for: `{shown}`')
        return {'source': 'ICIJ Offshore Leaks', 'responses': [{
            'preamble': f"Search for `{shown}`:", 'render': 'table', 'records': records,
            'raw_markdown': '_Names are matched by similarity (score 0-100). A listing is not evidence of wrongdoing._'}]}
    except Exception:
        log.exception("icij module error")
        return _text('The ICIJ Offshore Leaks lookup failed; see the bot log for details.')
