#!/usr/bin/env python3
"""What the reply shows.

The IOCs ThreatFox lists as a table (IOC, malware, threat, confidence, first
seen, tags, a link to the IOC's page), newest first and at most `MAX_RESULTS`,
`tone` danger; an address is matched as a whole, a domain or URL exactly.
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

_MARKDOWN = 'x-mb:markdown'
# An address as ThreatFox lists it, with its port: the address is what is asked.
_IPV4_PORT = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}')
# Answers for a value ThreatFox does not list: @ioc asks it about every value, so these get no reply.
_NOT_FOUND = ('no_result', 'no_results')
# The STIX types the renderer defangs: matterbot_formatting.defang_ioc().
_STIX = {'url': 'url', 'domain': 'domain-name', 'ip:port': 'ipv4-addr'}
_HASHES = (cmdutils.MD5, cmdutils.SHA256)


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _field(name, value, stixtype=None):
    field = {'name': name, 'value': str(value)}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _reply(text):
    return {'messages': [{'text': text}]}


def _parse(params):
    """(the request body, the value asked, its type), or None for a value ThreatFox is not asked about."""
    value = str(params[0]).strip() if params else ''
    port = _IPV4_PORT.fullmatch(value)
    query, itype = cmdutils.classify(port.group(1) if port else value)
    if itype == cmdutils.IP:
        # Addresses are listed with a port, so the search is ThreatFox's wildcard one; see _holds().
        return {'query': 'search_ioc', 'search_term': query}, query, itype
    if itype in (cmdutils.DOMAIN, cmdutils.URL):
        return {'query': 'search_ioc', 'search_term': query, 'exact_match': True}, query, itype
    if itype in _HASHES:
        # The docs list MD5 and SHA256 for search_hash, not SHA1.
        return {'query': 'search_hash', 'hash': query}, query, itype
    return None


def _holds(ioc, address):
    """Whether an IOC holds the address as a whole, not as part of a longer one (1.2.3.4 in 11.2.3.45)."""
    return re.search(r'(?<![\d.])' + re.escape(address) + r'(?!\d)', str(ioc or '')) is not None


def _row(ioc):
    tags = ioc.get('tags') if isinstance(ioc.get('tags'), list) else []
    confidence = str(ioc.get('confidence_level'))
    number = str(ioc.get('id') or '')
    reference = _field('Reference', f"[ThreatFox](https://threatfox.abuse.ch/ioc/{number}/)", _MARKDOWN) \
        if re.fullmatch(r'[0-9]+', number) else _field('Reference', '-')
    return {'fields': [
        _field('IOC', ioc.get('ioc') or '-', _STIX.get(str(ioc.get('ioc_type')))),
        _field('Malware', ioc.get('malware_printable') or ioc.get('malware') or '-'),
        _field('Threat', ioc.get('threat_type_desc') or ioc.get('threat_type') or '-'),
        _field('Confidence', f"{confidence}%" if re.fullmatch(r'[0-9]{1,3}', confidence) else '-'),
        _field('First Seen', ioc.get('first_seen') or '-'),
        _field('Tags', ', '.join(str(tag) for tag in tags if tag) or '-'),
        reference,
    ]}


@cmdutils.handles(cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    parsed = _parse(params)
    if not parsed:
        return {'messages': []}
    body, query, itype = parsed
    key = str(settings.APIURL['threatfox'].get('key') or '')
    if not key or key.startswith('<'):
        return _reply('ThreatFox is not configured. Set `key` in `settings.py`.')
    shown = f"`{_cell(query)}`"
    try:
        with requests.post(settings.APIURL['threatfox']['url'], json=body, headers={'Auth-Key': key, 'Accept': 'application/json'},
                           timeout=(10, 30), allow_redirects=False) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                answer = None
        if status in (401, 403):
            return _reply(f"ThreatFox refused the key (HTTP {status}).")
        if status == 429:
            return _reply("ThreatFox: rate-limited (HTTP 429).")
        if not isinstance(answer, dict):
            return _reply(f"ThreatFox sent no JSON for {shown} (HTTP {status}).")
        state = answer.get('query_status')
        if state in _NOT_FOUND:
            return {'messages': []}
        if state is None:
            return _reply(f"ThreatFox answered HTTP {status} to the lookup of {shown}, without a query status.")
        if state != 'ok':
            return _reply(f"ThreatFox answered `{_cell(state)}` for {shown} (HTTP {status}).")
        iocs = [ioc for ioc in answer.get('data') or [] if isinstance(ioc, dict)] if isinstance(answer.get('data'), list) else []
        if itype == cmdutils.IP:
            iocs = [ioc for ioc in iocs if _holds(ioc.get('ioc'), query)]
        if not iocs:
            return {'messages': []}
        iocs.sort(key=lambda ioc: str(ioc.get('first_seen') or ''), reverse=True)
        limit = max(1, int(settings.MAX_RESULTS))
        what = 'the sample ' if itype in _HASHES else ''
        section = {'preamble': f"ThreatFox IOCs for {what}{shown}:", 'render': 'table', 'tone': 'danger',
                   'records': [_row(ioc) for ioc in iocs[:limit]]}
        if len(iocs) > limit:
            section['raw_markdown'] = f"_The newest {limit} of {len(iocs)} are shown._"
        return {'source': 'ThreatFox', 'responses': [section]}
    except Exception:
        log.exception("threatfox module error")
        return _reply('The ThreatFox lookup failed; see the bot log for details.')
