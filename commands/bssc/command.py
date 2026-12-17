#!/usr/bin/env python3
"""What the reply shows.

One record with only the fields the answer has, Targeted Countries with flags
through `cmdutils.country_field()`, `tone` danger for a `BAD` reputation; the
associated references as a table, each linked only for a plain web address.
"""

import re
import ipaddress
import requests
import urllib.parse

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

_SOURCE = 'Broadcom Symantec Security Cloud'
_MARKDOWN = 'x-mb:markdown'
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
# Addresses the API refuses (HTTP 400): @ioc asks every module about every address, so these are not sent.
_UNASKED = [ipaddress.ip_network(net) for net in
            ('0.0.0.0/8', '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16')]
_ASKED = (cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL, cmdutils.SHA256)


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


def _json(response):
    try:
        return response.json()
    except ValueError:
        return None


def _token(key):
    """(the bearer token, None), or (None, a note on why there is none).

    The token endpoint is on the same regional host as the lookups (/v1/oauth2/tokens), and takes the
    client credentials as Basic auth and grant_type=client_credentials as form data.
    """
    parts = urllib.parse.urlsplit(settings.APIURL['bssc']['url'])
    url = f"{parts.scheme}://{parts.netloc}/v1/oauth2/tokens"
    with requests.post(url, data={'grant_type': 'client_credentials'}, headers={'Authorization': f"Basic {key}", 'Accept': 'application/json'},
                       timeout=(10, 30), allow_redirects=False) as response:
        status, answer = response.status_code, _json(response)
    token = answer.get('access_token') if isinstance(answer, dict) else None
    if status == 200 and isinstance(token, str) and token:
        return token, None
    if status in (401, 403):
        return None, f"{_SOURCE} refused the credentials (HTTP {status})."
    if status == 429:
        return None, f"{_SOURCE}: rate-limited (HTTP 429)."
    return None, f"{_SOURCE} gave no token (HTTP {status})."


def _list(value):
    return [str(item) for item in value if item not in (None, '')] if isinstance(value, list) else []


def _countries(codes):
    """The targeted countries, each with its flag when cmdutils.country_field() finds that safe for every one."""
    flagged = [cmdutils.country_field(code) for code in codes]
    if all(field.get('stixtype') == _MARKDOWN for field in flagged):
        return _field('Targeted Countries', ', '.join(field['value'] for field in flagged), _MARKDOWN)
    return _field('Targeted Countries', ', '.join(codes))


def _sections(answer, shown):
    risk = answer.get('threatRiskLevel') if isinstance(answer.get('threatRiskLevel'), dict) else {}
    categorization = answer.get('categorization') if isinstance(answer.get('categorization'), dict) else {}
    categories = [str(category.get('name')) for category in categorization.get('categories') or []
                  if isinstance(category, dict) and category.get('name')] if isinstance(categorization.get('categories'), list) else []
    targets = answer.get('targetOrgs') if isinstance(answer.get('targetOrgs'), dict) else {}
    reputation, confidence = answer.get('reputation'), answer.get('reputationConfidence')
    fields = []
    if reputation:
        fields.append(_field('Reputation', f"{reputation} (confidence {confidence})" if confidence not in (None, '') else reputation))
    for name, value in (('Threat Risk Level', risk.get('level')), ('Categories', ', '.join(categories)),
                        ('First Seen', answer.get('firstSeen')), ('Last Seen', answer.get('lastSeen')),
                        ('Prevalence', answer.get('prevalence')), ('Prevalence Band', answer.get('prevalenceBand'))):
        if value not in (None, ''):
            fields.append(_field(name, value))
    if _list(targets.get('topCountries')):
        fields.append(_countries(_list(targets.get('topCountries'))))
    for name, value in (('Targeted Industries', _list(targets.get('topIndustries'))), ('Threat Actors', _list(answer.get('actors')))):
        if value:
            fields.append(_field(name, ', '.join(value)))
    references = [reference for reference in answer.get('associatedReferences') or [] if isinstance(reference, dict)] \
        if isinstance(answer.get('associatedReferences'), list) else []
    sections = []
    if fields:
        card = {'preamble': f"{_SOURCE} for {shown}:", 'records': [{'fields': fields}]}
        if str(reputation).upper() == 'BAD':
            card['tone'] = 'danger'
        sections.append(card)
    if references:
        sections.append({'paragraph': 'Associated references', 'render': 'table', 'records': [{'fields': [
            _field('Description', reference.get('description') or '-'),
            _field('Link', f"[Open]({reference['url']})", _MARKDOWN) if _LINK_RE.fullmatch(str(reference.get('url')))
            else _field('Link', reference.get('url') or '-')]} for reference in references]})
    return sections


@cmdutils.handles(cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    query, itype = cmdutils.classify(str(params[0]).strip() if params else '')
    if itype not in _ASKED:
        return {'messages': []}
    if itype == cmdutils.IP and any(ipaddress.ip_address(query) in net for net in _UNASKED):
        return {'messages': []}
    key = str(settings.APIURL['bssc'].get('key') or '')
    if not key or key.startswith('<'):
        return _reply(f"{_SOURCE} is not configured. Set `key` in `settings.py`.")
    shown = f"`{_cell(query)}`"
    # A URL goes in the path percent-encoded once: unencoded, everything from its ? or # is dropped.
    path = f"/file/{query}" if itype == cmdutils.SHA256 else '/network/' + urllib.parse.quote(query, safe='')
    try:
        token, failed = _token(key)
        if failed:
            return _reply(failed)
        with requests.get(settings.APIURL['bssc']['url'].rstrip('/') + path, headers={'Authorization': f"Bearer {token}", 'Accept': 'application/json'},
                          timeout=(10, 30), allow_redirects=False) as response:
            status, answer = response.status_code, _json(response)
        if status == 404:
            return {'messages': []}
        if status in (401, 403):
            return _reply(f"{_SOURCE} refused the token (HTTP {status}).")
        if status == 429:
            return _reply(f"{_SOURCE}: rate-limited or out of its daily quota (HTTP 429).")
        if status != 200:
            return _reply(f"{_SOURCE} answered HTTP {status} to the lookup of {shown}.")
        if not isinstance(answer, dict):
            return _reply(f"{_SOURCE} sent no JSON for {shown}.")
        sections = _sections(answer, shown)
        return {'source': _SOURCE, 'responses': sections} if sections else {'messages': []}
    except Exception:
        log.exception("bssc module error")
        return _reply(f"The {_SOURCE} lookup failed; see the bot log for details.")
