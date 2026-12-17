#!/usr/bin/env python3
"""What the reply shows.

One record in two groups (Location, Network); the ISP left out when it is the
organisation again.
"""

import logging
import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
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

# IPv4 only: the module validates with a v4 regex and does not handle IPv6.
_IPV4_RE = re.compile(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$")
_EMPTY = (None, '', '-')
_LOCATION = (('region', 'Region'), ('city', 'City'), ('postal', 'Postal Code'), ('continent', 'Continent'))
_NETWORK = (('org', 'Organisation'), ('isp', 'ISP'), ('domain', 'Domain'))


def _asn(value):
    """An AS number as AS15169, whether the API sends 15169 or "AS15169"."""
    value = str(value)
    return value if value[:2].upper() == 'AS' else f'AS{value}'


def _field(group, name, value):
    return {'name': name, 'value': value, 'group': group}


def _fields(answer):
    """Every field the answer has, grouped as Location and Network."""
    fields = []
    if answer.get('country') not in _EMPTY:
        fields.append(cmdutils.country_field(answer.get('country_code'), answer['country'], group='Location'))
    fields += [_field('Location', label, answer[key]) for key, label in _LOCATION if answer.get(key) not in _EMPTY]
    timezone = answer.get('timezone')
    if isinstance(timezone, dict) and timezone.get('id') not in _EMPTY:
        utc = f" (UTC {timezone['utc']})" if timezone.get('utc') not in _EMPTY else ''
        fields.append(_field('Location', 'Timezone', f"{timezone['id']}{utc}"))
    if answer.get('latitude') is not None and answer.get('longitude') is not None:
        fields.append(_field('Location', 'Coordinates', f"{answer['latitude']}, {answer['longitude']}"))
    connection = answer.get('connection') if isinstance(answer.get('connection'), dict) else {}
    if connection.get('asn') not in (None, '', 0):
        fields.append(_field('Network', 'ASN', _asn(connection['asn'])))
    for key, label in _NETWORK:
        value = connection.get(key)
        # The ISP is often the organisation again.
        if value not in _EMPTY and not (key == 'isp' and value == connection.get('org')):
            fields.append(_field('Network', label, value))
    return fields


@cmdutils.handles(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return None
    query = params[0].replace('[.]', '.')
    if not _IPV4_RE.fullmatch(query):
        return None
    ip = query.split(':')[0]
    try:
        with requests.get(settings.APIURL['ipwhois']['url'] + ip, timeout=(10, 30)) as response:
            answer = response.json()
        if not isinstance(answer, dict) or answer.get('success') is not True:
            return {'messages': [{'text': f'IPWHOIS errored out while searching for `{ip}`'}]}
        fields = _fields(answer)
        if not fields:
            return {'messages': [{'text': f'IPWHOIS has no data for `{ip}`.'}]}
        return {'source': 'IPWHOIS', 'responses': [{'preamble': f'Lookup of `{ip}`:', 'records': [{'fields': fields}]}]}
    except Exception:
        # Exceptions have no .message in Python 3: this used to raise again. Their
        # text stays in the log, as in the other modules.
        log.exception("ipwhois module error")
        return {'messages': [{'text': 'The IPWHOIS lookup failed; see the bot log for details.'}]}
