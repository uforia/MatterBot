#!/usr/bin/env python3
"""What the reply shows.

One record in two groups (Location, Network); the token in an `Authorization`
header, and none when it is not set.
"""

import ipaddress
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


_EMPTY = (None, '')
_LOCATION = (('city', 'City'), ('region', 'Region'), ('postal', 'Postal Code'), ('timezone', 'Timezone'))


def _address(value):
    """The address, as ipaddress writes it; None for anything else.

    Not with an IPv6 zone (fe80::1%eth0): ipaddress takes any text after the %, a backtick too.
    """
    value = value.strip().replace('[.]', '.').replace('[:]', ':')
    if '%' in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _fields(answer):
    """The answer's location and network, in two groups."""
    fields = []
    if answer.get('country') not in _EMPTY:
        fields.append(cmdutils.country_field(answer['country'], group='Location'))
    fields += [{'name': name, 'value': str(answer[key]), 'group': 'Location'}
               for key, name in _LOCATION if answer.get(key) not in _EMPTY]
    if answer.get('loc') not in _EMPTY:
        fields.append({'name': 'Coordinates', 'value': str(answer['loc']).replace(',', ', '), 'group': 'Location'})
    network = [('Hostname', answer.get('hostname')), ('Organisation', answer.get('org')),
               ('Anycast', 'Yes' if answer.get('anycast') else None)]
    fields += [{'name': name, 'value': str(value), 'group': 'Network'} for name, value in network if value not in _EMPTY]
    return fields


def _failed(text):
    return {'messages': [{'text': text}]}


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _failed("No parameters provided.")
    address = _address(params[0])
    if not address:
        return {'messages': []}
    headers = {
        'Accept': 'application/json',
        'User-Agent': 'MatterBot integration for ipinfo v0.1',
    }
    # In a header, not in the URL. Without a token ipinfo still answers, with a lower limit.
    token = settings.APIURL['ipinfo'].get('key')
    if token and not str(token).startswith('<'):
        headers['Authorization'] = f'Bearer {token}'
    try:
        response = requests.get(settings.APIURL['ipinfo']['url'] + address, headers=headers, timeout=(10, 30))
    except requests.exceptions.RequestException:
        log.exception("ipinfo module error")
        return _failed('The ipinfo lookup failed; see the bot log for details.')
    if response.status_code == 429:
        return _failed('ipinfo: rate-limited (HTTP 429).')
    if response.status_code in (401, 403):
        return _failed(f'ipinfo refused the token (HTTP {response.status_code}).')
    if response.status_code != 200:
        return _failed(f'ipinfo returned HTTP {response.status_code}.')
    try:
        answer = response.json()
    except ValueError:
        log.exception("ipinfo returned non-JSON")
        return _failed('ipinfo returned a non-JSON response.')
    if not isinstance(answer, dict):
        return _failed(f'ipinfo has no data for `{address}`.')
    if answer.get('bogon'):
        return _failed(f'ipinfo: `{address}` is a bogon address (private or reserved), with no location or network.')
    fields = _fields(answer)
    if not fields:
        return _failed(f'ipinfo has no data for `{address}`.')
    return {'source': 'IPinfo', 'responses': [{'preamble': f'Lookup of `{address}`:', 'records': [{'fields': fields}]}]}
