#!/usr/bin/env python3
"""What the reply shows.

Detection flags, the Tor or relay details, Network and Location; `tone` warning
for a VPN, Tor exit or relay.
"""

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
_FLAGS = (('is_vpn', 'VPN'), ('is_tor', 'TOR'), ('is_relay', 'Privacy Relay'), ('is_anycast', 'Anycast'), ('is_bogon', 'Bogon'))
# Tor and relay hits carry the provider, the confidence and when the address was
# last seen in that role: the part other IP lookups do not show.
_DETAILS = (('provider_name', 'Provider'), ('confidence', 'Confidence'), ('last_seen', 'Last Seen'))
_HITS = (('is_tor', 'tor', 'TOR'), ('is_relay', 'relay', 'Privacy Relay'))
_NETWORK = (('prefix', 'CIDR'), ('name', 'Organisation'), ('domain', 'Domain'))


def _asn(value):
    """An AS number as AS15169, whether the API sends 15169 or "AS15169"."""
    value = str(value)
    return value if value[:2].upper() == 'AS' else f'AS{value}'


def _field(group, name, value, stixtype=None):
    field = {'name': name, 'value': value, 'group': group}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _fields(answer):
    """Every field the answer has, grouped as Detection, the hit's details, Network and Location."""
    fields = [_field('Detection', label, ':exclamation:' if answer[key] else ':heavy_minus_sign:', _MARKDOWN)
              for key, label in _FLAGS if key in answer]
    for flag, section, group in _HITS:
        details = answer.get(section)
        if answer.get(flag) and isinstance(details, dict):
            fields += [_field(group, label, details[key]) for key, label in _DETAILS if details.get(key)]
    network = answer.get('asn') if isinstance(answer.get('asn'), dict) else {}
    if network.get('asn'):
        fields.append(_field('Network', 'ASN', _asn(network['asn'])))
    fields += [_field('Network', label, network[key]) for key, label in _NETWORK if network.get(key)]
    if answer.get('hostname'):
        fields.append(_field('Network', 'Hostname', answer['hostname']))
    location = answer.get('location') if isinstance(answer.get('location'), dict) else {}
    if location.get('country_name'):
        fields.append(cmdutils.country_field(location.get('country'), location['country_name'], group='Location'))
    if location.get('timezone'):
        fields.append(_field('Location', 'Timezone', location['timezone']))
    return fields


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': 'You must specify an IP address!'}]}
    query, querytype = cmdutils.classify(params[0])
    if querytype not in (cmdutils.IP, cmdutils.IPV6):
        return {'messages': [{'text': 'You must specify an IP address!'}]}
    headers = {
        'Accept': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for VPNDetection v1.0',
    }
    if settings.APIURL['vpndetection'].get('key'):
        headers['Authorization'] = f"Bearer {settings.APIURL['vpndetection']['key']}"
    failed = {'messages': [{'text': 'Failed VPNDetection lookup, check address validity or try again later ...'}]}
    try:
        with requests.get(settings.APIURL['vpndetection']['url'] + query, headers=headers, timeout=(10, 30)) as response:
            if response.status_code != 200:
                return failed
            answer = response.json()
        if not isinstance(answer, dict):
            return failed
        fields = _fields(answer)
        if not fields:
            return {'messages': [{'text': f'VPNDetection has no data for `{query}`.'}]}
        section = {'preamble': f'Lookup of `{query}`:', 'records': [{'fields': fields}]}
        # A VPN, a Tor exit or a privacy relay is what this lookup is for: the card says so in amber.
        if any(answer.get(key) for key in ('is_vpn', 'is_tor', 'is_relay')):
            section['tone'] = 'warning'
        return {'source': 'VPNDetection', 'responses': [section]}
    except Exception:
        # Never interpolate the exception into the channel: with a key set, it may carry the request.
        log.exception("vpndetection module error")
        return {'messages': [{'text': 'The VPNDetection lookup failed; see the bot log for details.'}]}
