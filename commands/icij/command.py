#!/usr/bin/env python3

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

def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

def _row(result):
    """One table row for a match, or None when the match has no usable name."""
    if not isinstance(result, dict) or not result.get('name'):
        return None
    types = result.get('types')
    kinds = [t['name'] for t in types if isinstance(t, dict) and t.get('name')] if isinstance(types, list) else []
    score = result.get('score')
    score = f'{score:.0f}' if isinstance(score, (int, float)) and not isinstance(score, bool) else '-'
    node = str(result.get('id') or '')
    link = settings.APIURL['icij']['node'] + node if _NODE_ID_RE.fullmatch(node) else '-'
    kind = f"`{_cell(', '.join(kinds))}`" if kinds else '-'
    source = f"`{_cell(result['description'])}`" if result.get('description') else '-'
    return f"| `{_cell(result['name'])}` | {kind} | {source} | {score} | {link} |\n"

def process(command, channel, username, params, files, conn):
    messages = []
    query = ' '.join(params).strip() if params else ''
    if not query:
        return {'messages': [{'text': 'You must specify a name to search for!'}]}
    if len(query) > MAX_QUERY:
        return {'messages': [{'text': f'That name is too long (at most {MAX_QUERY} characters).'}]}
    headers = {
        'Accept': settings.CONTENTTYPE,
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for ICIJ Offshore Leaks v1.0',
    }
    try:
        body = {'query': query, 'limit': settings.LIMIT}
        with requests.post(settings.APIURL['icij']['url'], json=body, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
            if response.status_code == 429:
                messages.append({'text': 'ICIJ Offshore Leaks lookup limit reached, try again later ...'})
                return {'messages': messages}
            # A search answers 201; a 200 is accepted as well.
            if response.status_code not in (200, 201):
                messages.append({'text': FAILED})
                return {'messages': messages}
            json_response = response.json()
        # "No match" is only said for an answer that carries a result list.
        if not isinstance(json_response, dict) or not isinstance(json_response.get('result'), list):
            messages.append({'text': FAILED})
            return {'messages': messages}
        shown = _cell(query)
        rows = [row for row in map(_row, json_response['result'][:settings.LIMIT]) if row]
        if not rows:
            messages.append({'text': f'No match in the ICIJ Offshore Leaks Database for: `{shown}`'})
            return {'messages': messages}
        message = f"**ICIJ Offshore Leaks search for:** `{shown}`\n\n"
        message += "| Name | Type | Source | Score | Link |\n"
        message += "| :- | :- | :- | -: | :- |\n"
        message += ''.join(rows)
        message += "\n_Names are matched by similarity (score 0-100). A listing is not evidence of wrongdoing._\n"
        messages.append({'text': message})
    except Exception:
        log.exception("icij module error")
        messages.append({'text': 'The ICIJ Offshore Leaks lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
