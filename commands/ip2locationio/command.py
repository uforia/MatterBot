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

_MARKDOWN = 'x-mb:markdown'
# The flag is an emoji outside any code span, so it is shown only for a code of two
# letters, next to a name of letters, digits, spaces and . , ' ( ) - (no backtick).
_COUNTRY_CODE_RE = re.compile(r'[A-Za-z]{2}')
_COUNTRY_NAME_RE = re.compile(r"[\w .,'()-]+")
_EMPTY = (None, '', '-')
_LOCATION = (('region_name', 'Region'), ('city_name', 'City'), ('zip_code', 'Postal Code'), ('time_zone', 'UTC Offset'))
_NETWORK = (('as', 'Organisation'), ('isp', 'ISP'), ('domain', 'Domain'), ('usage_type', 'Usage Type'))
# The free plan returns a single is_proxy flag. Paid plans add a proxy object
# with the individual flags, which are shown when present.
_DETECTION = (('is_vpn', 'VPN'), ('is_tor', 'TOR'), ('is_data_center', 'Data Center'),
              ('is_public_proxy', 'Public Proxy'), ('is_web_proxy', 'Web Proxy'),
              ('is_residential_proxy', 'Residential Proxy'))


def _field(group, name, value, stixtype=None):
    field = {'name': name, 'value': value, 'group': group}
    if stixtype:
        field['stixtype'] = stixtype
    return field


def _flag(name, value):
    return _field('Detection', name, ':exclamation:' if value else ':heavy_minus_sign:', _MARKDOWN)


def _country(answer):
    code, name = str(answer.get('country_code') or ''), str(answer.get('country_name') or '')
    if _COUNTRY_CODE_RE.fullmatch(code) and _COUNTRY_NAME_RE.fullmatch(name):
        return _field('Location', 'Country', f':flag-{code.lower()}: `{name}`', _MARKDOWN)
    return _field('Location', 'Country', name)


def _fields(answer):
    """Every field the answer has, grouped as Location, Network and Detection."""
    fields = []
    if answer.get('country_name') not in _EMPTY:
        fields.append(_country(answer))
    fields += [_field('Location', label, answer[key]) for key, label in _LOCATION if answer.get(key) not in _EMPTY]
    if answer.get('latitude') is not None and answer.get('longitude') is not None:
        fields.append(_field('Location', 'Coordinates', f"{answer['latitude']}, {answer['longitude']}"))
    if answer.get('asn') not in _EMPTY:
        fields.append(_field('Network', 'ASN', f"AS{answer['asn']}"))
    fields += [_field('Network', label, answer[key]) for key, label in _NETWORK if answer.get(key) not in _EMPTY]
    if 'is_proxy' in answer:
        fields.append(_flag('Proxy', answer['is_proxy']))
    proxy = answer.get('proxy')
    if isinstance(proxy, dict):
        fields += [_flag(label, proxy[key]) for key, label in _DETECTION if key in proxy]
        if proxy.get('proxy_type') not in _EMPTY:
            fields.append(_field('Detection', 'Proxy Type', proxy['proxy_type']))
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
        'User-Agent': 'MatterBot integration for IP2Location.io v1.0',
    }
    # The key goes in a header rather than the URL, so it never ends up in a logged request URL.
    if settings.APIURL['ip2locationio'].get('key'):
        headers['Authorization'] = f"Bearer {settings.APIURL['ip2locationio']['key']}"
    try:
        apiurl = settings.APIURL['ip2locationio']['url']
        with requests.get(apiurl, params={'ip': query}, headers=headers, timeout=(10, 30)) as response:
            try:
                answer = response.json()
            except ValueError:
                answer = {}
            if response.status_code != 200 or not isinstance(answer, dict) or 'error' in answer:
                if response.status_code == 429:
                    text = 'IP2Location.io lookup limit reached; set an API key or try again later ...'
                else:
                    text = 'Failed IP2Location.io lookup, check address validity or try again later ...'
                return {'messages': [{'text': text}]}
        fields = _fields(answer)
        if not fields:
            return {'messages': [{'text': f'IP2Location.io has no data for `{query}`.'}]}
        return {'source': 'IP2Location.io', 'responses': [{
            'preamble': f'Location of `{query}`, data from [IP2Location.io](https://www.ip2location.io):',
            'records': [{'fields': fields}],
        }]}
    except Exception:
        # Never interpolate the exception into the channel: with a key set, it may carry the request.
        log.exception("ip2locationio module error")
        return {'messages': [{'text': 'The IP2Location.io lookup failed; see the bot log for details.'}]}
