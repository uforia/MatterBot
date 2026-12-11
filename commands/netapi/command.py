#!/usr/bin/env python3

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

# The list page is rendered as a bare link, so it must be a netapi.com URL made of
# plain URL characters: no spaces, brackets or @ that could carry markdown or a mention.
_LIST_PAGE_RE = re.compile(r'^https://netapi\.com/[A-Za-z0-9._~/?#&=%-]*$')

def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

@cmdutils.handles(cmdutils.IP, cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    if not params:
        return {'messages': [{'text': 'You must specify an IPv4 address or a domain!'}]}
    query, querytype = cmdutils.classify(params[0])
    if querytype not in (cmdutils.IP, cmdutils.DOMAIN):
        return {'messages': [{'text': 'You must specify an IPv4 address or a domain!'}]}
    headers = {
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for NetAPI v1.0',
    }
    try:
        apiurl = settings.APIURL['netapi']['url'] + requests.utils.quote(query, safe='')
        with requests.get(apiurl, headers=headers, timeout=(10, 30)) as response:
            if response.status_code == 429:
                messages.append({'text': 'NetAPI lookup limit reached (30 a minute, 1,000 a day), try again later ...'})
                return {'messages': messages}
            if response.status_code != 200:
                messages.append({'text': 'Failed NetAPI lookup, check the address or domain or try again later ...'})
                return {'messages': messages}
            json_response = response.json()
        # "Not listed" is a verdict the AI analyst acts on, so only an answer that
        # carries both verdict fields may produce it; anything else is a failed lookup.
        if not isinstance(json_response, dict) or not {'listed_now', 'listed_ever'} <= json_response.keys():
            messages.append({'text': 'Failed NetAPI lookup, check the address or domain or try again later ...'})
            return {'messages': messages}
        if json_response.get('listed_now'):
            verdict = ':exclamation: Listed now'
        elif json_response.get('listed_ever'):
            verdict = ':warning: Listed in the past'
        else:
            verdict = ':heavy_minus_sign: Not listed'
        message = f"**NetAPI compromised check for:** `{query}`\n\n"
        message += f"| NetAPI | `{query}` |\n"
        message += "| :- | -: |\n"
        message += f"| **Verdict** | {verdict} |\n"
        fields = (
            ('matched_value', 'Matched'),
            ('block_reason', 'Reason'),
            ('threat_type', 'Threat Type'),
            ('first_seen', 'First Seen'),
            ('last_seen', 'Last Seen'),
        )
        for field, title in fields:
            value = json_response.get(field)
            # A domain matches through its parent; show the match only when it differs.
            if field == 'matched_value' and value == query:
                continue
            if value:
                message += f"| **{title}** | `{_cell(value)}` |\n"
        registrar = json_response.get('registrar') or {}
        if isinstance(registrar, dict) and registrar.get('name'):
            message += f"| **Registrar** | `{_cell(registrar['name'])}` |\n"
        lists = json_response.get('lists') or {}
        if isinstance(lists, dict) and _LIST_PAGE_RE.match(str(lists.get('page') or '')):
            message += f"| **List** | {lists['page']} |\n"
        messages.append({'text': message})
    except Exception:
        log.exception("netapi module error")
        messages.append({'text': 'The NetAPI lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
