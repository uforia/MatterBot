#!/usr/bin/env python3
"""What the reply shows.

One record as a field/value table; a verdict and a validated link as
`x-mb:markdown`.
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

# The list page is rendered as a bare link, so it must be a netapi.com URL made of
# plain URL characters: no spaces, brackets or @ that could carry markdown or a mention.
_LIST_PAGE_RE = re.compile(r'^https://netapi\.com/[A-Za-z0-9._~/?#&=%-]*$')

_STIXTYPES = {cmdutils.IP: 'ipv4-addr', cmdutils.DOMAIN: 'domain-name'}
# Written by this module, so rendered as Markdown; everything else is the API's.
_MARKDOWN = 'x-mb:markdown'

@cmdutils.handles(cmdutils.IP, cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': 'You must specify an IPv4 address or a domain!'}]}
    query, querytype = cmdutils.classify(params[0])
    if querytype not in (cmdutils.IP, cmdutils.DOMAIN):
        return {'messages': [{'text': 'You must specify an IPv4 address or a domain!'}]}
    headers = {
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for NetAPI v1.0',
    }
    failed = {'messages': [{'text': 'Failed NetAPI lookup, check the address or domain or try again later ...'}]}
    try:
        apiurl = settings.APIURL['netapi']['url'] + requests.utils.quote(query, safe='')
        with requests.get(apiurl, headers=headers, timeout=(10, 30)) as response:
            if response.status_code == 429:
                return {'messages': [{'text': 'NetAPI lookup limit reached (30 a minute, 1,000 a day), try again later ...'}]}
            if response.status_code != 200:
                return failed
            json_response = response.json()
        # "Not listed" is a verdict the AI analyst acts on, so only an answer that
        # carries both verdict fields may produce it; anything else is a failed lookup.
        if not isinstance(json_response, dict) or not {'listed_now', 'listed_ever'} <= json_response.keys():
            return failed
        if json_response.get('listed_now'):
            verdict, tone = ':exclamation: Listed now', 'danger'
        elif json_response.get('listed_ever'):
            verdict, tone = ':warning: Listed in the past', 'warning'
        else:
            verdict, tone = ':heavy_minus_sign: Not listed', 'good'
        fields = [{'name': 'Verdict', 'value': verdict, 'stixtype': _MARKDOWN}]
        # A domain matches through its parent; show the match only when it differs.
        matched = json_response.get('matched_value')
        if matched and matched != query:
            fields.append({'name': 'Matched', 'value': matched, 'stixtype': _STIXTYPES[querytype]})
        for field, title in (
            ('block_reason', 'Reason'),
            ('threat_type', 'Threat Type'),
            ('first_seen', 'First Seen'),
            ('last_seen', 'Last Seen'),
        ):
            if json_response.get(field):
                fields.append({'name': title, 'value': json_response[field]})
        registrar = json_response.get('registrar') or {}
        if isinstance(registrar, dict) and registrar.get('name'):
            fields.append({'name': 'Registrar', 'value': registrar['name']})
        lists = json_response.get('lists') or {}
        if isinstance(lists, dict) and _LIST_PAGE_RE.match(str(lists.get('page') or '')):
            fields.append({'name': 'List', 'value': lists['page'], 'stixtype': _MARKDOWN})
        return {
            'source': 'NetAPI compromised check',
            'responses': [{
                'preamble': f"Compromised check for `{query}`:",
                'records': [{'fields': fields}],
                'tone': tone,
            }],
        }
    except Exception:
        log.exception("netapi module error")
        return {'messages': [{'text': 'The NetAPI lookup failed; see the bot log for details.'}]}
