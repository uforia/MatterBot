#!/usr/bin/env python3
"""What the reply shows.

A domain as one record from Iris Investigate (risk score and its components,
whether it is active, dates, registrar, registrant, each address a typed field,
hosting, country, name servers, mail servers and tags, at most `MAX_ITEMS` of
each); a row without a value is left out. An IPv4 address as a table of the
domains that point at it, highest risk score first as DomainTools sorts them,
at most `ENTRIES`; more than 10,000 matches, which DomainTools does not list,
is said in words.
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

_PARAMETERS = {cmdutils.DOMAIN: 'domain', cmdutils.IP: 'ip'}
_USAGE = 'You must specify a domain or an IPv4 address!'
_STRIP_RE = re.compile('[`|\n\r\'"]')
_FAILED = 'Failed DomainTools lookup, try again later ...'


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=100):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _value(field):
    """What an Iris field holds: most are {'value': ..., 'count': ...}; None when empty."""
    if isinstance(field, dict):
        field = field.get('value')
    if isinstance(field, bool) or not isinstance(field, (str, int, float)) or field == '':
        return None
    return field


def _values(items, key, limit):
    """The `key` of each entry of a list field, such as the host of every name server."""
    if not isinstance(items, list):
        return []
    found = [_value(item.get(key)) for item in items if isinstance(item, dict)]
    return [value for value in found if value is not None][:limit]


def _risk(result):
    risk = result.get('domain_risk')
    return _value(risk.get('risk_score')) if isinstance(risk, dict) else None


def _risk_components(result):
    risk = result.get('domain_risk')
    components = risk.get('components') if isinstance(risk, dict) else None
    if not isinstance(components, list):
        return None
    parts = [' '.join(str(part) for part in (component['name'], component.get('risk_score'))
                      if isinstance(part, (str, int)) and not isinstance(part, bool))
             for component in components if isinstance(component, dict) and component.get('name')]
    return ', '.join(parts) or None


def _domain_record(result, limit):
    """Every row of a domain lookup; a row without a value is left out."""
    active = result.get('active')
    rows = [
        ('Domain', _value(result.get('domain')), 'domain-name'),
        ('Risk score', _risk(result), None),
        ('Risk components', _risk_components(result), None),
        ('Active', {True: 'Yes', False: 'No'}.get(active), None),
        ('First seen', _value(result.get('first_seen')), None),
        ('Created', _value(result.get('create_date')), None),
        ('Expires', _value(result.get('expiration_date')), None),
        ('Registrar', _value(result.get('registrar')), None),
        ('Registrant', _value(result.get('registrant_org')) or _value(result.get('registrant_name')), None),
    ]
    rows += [('IP address', address, 'ipv4-addr') for address in _values(result.get('ip'), 'address', limit)]
    for name, key in (('Hosting', 'isp'), ('Country', 'country_code')):
        distinct = list(dict.fromkeys(str(value) for value in _values(result.get('ip'), key, limit)))
        rows.append((name, ', '.join(distinct) or None, None))
    rows += [
        ('Name servers', ', '.join(map(str, _values(result.get('name_server'), 'host', limit))) or None, None),
        ('Mail servers', ', '.join(map(str, _values(result.get('mx'), 'host', limit))) or None, None),
        ('Tags', ', '.join(map(str, _values(result.get('tags'), 'label', limit))) or None, None),
    ]
    fields = []
    for name, value, stixtype in rows:
        if value is None:
            continue
        field = {'name': name, 'value': value}
        if stixtype:
            field['stixtype'] = stixtype
        fields.append(field)
    return {'fields': fields}


def _hosted_record(result):
    """One row of an IP address lookup. Every row has the same columns, so empty ones stay."""
    return {'fields': [
        {'name': 'Domain', 'value': _value(result.get('domain')), 'stixtype': 'domain-name'},
        {'name': 'Risk score', 'value': _risk(result)},
        {'name': 'Created', 'value': _value(result.get('create_date'))},
        {'name': 'Registrar', 'value': _value(result.get('registrar'))},
    ]}


def _hosted_section(query, results, answer):
    def by_risk(result):
        risk = _risk(result)
        return -risk if isinstance(risk, (int, float)) else 1

    shown = sorted(results, key=by_risk)[:int(settings.ENTRIES)]
    total = answer.get('total_count')
    total = total if isinstance(total, int) and not isinstance(total, bool) else len(results)
    quoted = _plain(query)
    preamble = f"Domains that point at `{quoted}`: {len(shown)} shown of {total}, highest risk score first."
    return {'preamble': preamble, 'records': [_hosted_record(result) for result in shown], 'render': 'table'}


def _refused(response):
    """An answer other than 200: DomainTools' own message (error.message) when it sent one."""
    try:
        error = response.json().get('error')
    except (ValueError, AttributeError):
        error = None
    message = error.get('message') if isinstance(error, dict) else None
    if not isinstance(message, str) or not message.strip():
        return _FAILED
    said = _plain(message, 200)
    return f"DomainTools answered with HTTP {int(response.status_code)}: `{said}`"


@cmdutils.handles(cmdutils.DOMAIN, cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _text(_USAGE)
    query, querytype = cmdutils.classify(params[0])
    if querytype not in _PARAMETERS:
        return _text(_USAGE)
    key = settings.APIURL['domaintools'].get('key')
    if not isinstance(key, str) or not key or key.startswith('<'):
        return _text('DomainTools is not configured. Set `key` in `settings.py`.')
    quoted = _plain(query)
    params = {_PARAMETERS[querytype]: query}
    if querytype == cmdutils.IP:
        # Sorted by DomainTools, so the first page holds the highest scores of all the domains.
        # A page holds 1 to 500 results (iris.yml, resultsPageSize).
        page_size = max(1, min(500, int(settings.ENTRIES)))
        params.update({'sort_by': 'risk_score', 'sort_direction': 'dsc', 'page_size': page_size})
    headers = {
        'Accept': settings.CONTENTTYPE,
        'X-Api-Key': str(settings.APIURL['domaintools']['key']),
        'User-Agent': 'MatterBot integration for DomainTools v1.0',
    }
    try:
        # The key is in a header of its own, which `requests` keeps on a redirect to another host.
        with requests.get(settings.APIURL['domaintools']['url'], headers=headers,
                          params=params,
                          timeout=(10, 30), allow_redirects=False) as response:
            if response.status_code in (401, 403):
                return _text('DomainTools refused the API key, or the account has no access to Iris Investigate.')
            if response.status_code == 404:
                return _text(f"DomainTools has no record of `{quoted}`.")
            if response.status_code in (429, 503):
                return _text('DomainTools is unavailable or its query limit is reached, try again later ...')
            if response.status_code != 200:
                return _text(_refused(response))
            answer = response.json()
        answer = answer.get('response') if isinstance(answer, dict) else None
        error = answer.get('error') if isinstance(answer, dict) else None
        if isinstance(error, dict) and error.get('code') == 413:
            # More than 10,000 matches: DomainTools answers 200 with this error and no results.
            return _text(f"More than 10,000 domains match `{quoted}`, so DomainTools returns none of them.")
        if not isinstance(answer, dict) or not isinstance(answer.get('results'), list):
            return _text(_FAILED)
        results = [result for result in answer['results'] if isinstance(result, dict)]
        if not results:
            hint = ' It looks up registered domains, not hostnames below them.' if querytype == cmdutils.DOMAIN else ''
            return _text(f"DomainTools has no record of `{quoted}`.{hint}")
        if querytype == cmdutils.IP:
            section = _hosted_section(query, results, answer)
        else:
            section = {'preamble': f"Iris Investigate profile of `{quoted}`:",
                       'records': [_domain_record(results[0], int(settings.MAX_ITEMS))]}
        return {'source': 'DomainTools', 'responses': [section]}
    except Exception:
        log.exception("domaintools module error")
        return _text('The DomainTools lookup failed; see the bot log for details.')
