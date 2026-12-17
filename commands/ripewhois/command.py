#!/usr/bin/env python3
"""What the reply shows.

Registry keys read in any case, so ARIN's `Country` and RIPE's `country` both
count; each value once over all records.
"""

import re
import logging
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
from commands import cmdutils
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

# IPv4 only: the module validates with a v4 regex and does not handle IPv6.
log = logging.getLogger('MatterBot')


_IPV4_RE = re.compile(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$")
# Registry keys, read in any case: RIPE, APNIC and AFRINIC write `country`,
# ARIN writes `Country`. Each field collects the values of its keys over all records.
_KEYS = {
    'inetnum': 'Range', 'inet6num': 'Range', 'netrange': 'Range',
    'cidr': 'CIDR', 'route': 'CIDR', 'route6': 'CIDR',
    'origin': 'Origin AS', 'originas': 'Origin AS',
    'netname': 'Network Name',
    'orgname': 'Organisation', 'org-name': 'Organisation', 'descr': 'Organisation',
    'country': 'Country',
}
_GROUPS = (('Network', ('Range', 'CIDR', 'Origin AS')), ('Owner', ('Network Name', 'Organisation')))
_ASN_RE = re.compile(r'(?i)(?:AS)?([0-9]{1,10})')


def _collected(data):
    """Every value of the keys in _KEYS, per field, each once, in the order the records give them."""
    found = {}
    for subtree in ('records', 'irr_records'):
        for record in data.get(subtree) or []:
            for entry in record if isinstance(record, list) else []:
                if not isinstance(entry, dict) or str(entry.get('key', '')).lower() not in _KEYS:
                    continue
                label = _KEYS[str(entry['key']).lower()]
                for value in str(entry.get('value') or '').split(', '):
                    value = value.strip()
                    if label == 'Origin AS' and _ASN_RE.fullmatch(value):
                        value = 'AS' + _ASN_RE.fullmatch(value).group(1)
                    if value:
                        found.setdefault(label, {})[value] = None
    return {label: list(values) for label, values in found.items()}


def _fields(data):
    found = _collected(data)
    fields = []
    for group, labels in _GROUPS:
        fields += [{'name': label, 'value': ', '.join(found[label]), 'group': group} for label in labels if label in found]
    countries = found.get('Country', [])
    if len(countries) == 1:
        fields.append(cmdutils.country_field(countries[0], group='Owner'))
    elif countries:
        fields.append({'name': 'Country', 'value': ', '.join(countries), 'group': 'Owner'})
    authorities = [str(name).upper() for name in data.get('authorities') or [] if name]
    if fields and authorities:
        fields.append({'name': 'Registry', 'value': ', '.join(authorities), 'group': 'Owner'})
    return fields


@cmdutils.handles(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return None
    query = params[0].replace('[', '').replace(']', '').replace('hxxp', 'http')
    if not _IPV4_RE.fullmatch(query):
        return None
    ip = query.split(':')[0]
    try:
        with requests.get(settings.APIURL['ripewhois']['url'] + ip, timeout=(10, 30)) as response:
            answer = response.json()
        if not isinstance(answer, dict) or answer.get('status') == 'error':
            return {'messages': [{'text': f'RIPE WHOIS errored out while searching for `{ip}`'}]}
        fields = _fields(answer['data']) if isinstance(answer.get('data'), dict) else []
        if not fields:
            return {'messages': [{'text': f'RIPE WHOIS has no records for `{ip}`.'}]}
        return {'source': 'RIPE WHOIS', 'responses': [{'preamble': f'Lookup of `{ip}`:', 'records': [{'fields': fields}]}]}
    except Exception:
        log.exception("ripewhois module error")
        return {'messages': [{'text': 'The RIPE WHOIS lookup failed; see the bot log for details.'}]}
