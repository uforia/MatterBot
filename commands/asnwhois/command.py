#!/usr/bin/env python3
"""What the reply shows.

One record from CAIDA ASRank (name, country with its flag, registry, rank,
peers, providers, customers, customer cone, coordinates) and the address
OpenStreetMap has for its coordinates, with OpenStreetMap's attribution.
"""

from commands import cmdutils
import logging
import re
import requests

log = logging.getLogger('MatterBot')

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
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

_SOURCE = 'ASN WHOIS'
_ASN = re.compile(r'(?i)(?:AS)?([0-9]{1,10})')
_HEADERS = {'Accept': 'application/json', 'User-Agent': 'MatterBot integration for ASNWHOIS v0.1'}
_ATTRIBUTION = "_The location is OpenStreetMap's address for the coordinates; data © [OpenStreetMap contributors](https://www.openstreetmap.org/copyright)._"


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _json(response):
    try:
        return response.json()
    except ValueError:
        return None


def _coordinate(value, limit):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and -limit <= value <= limit


def _location(latitude, longitude):
    """The address OpenStreetMap gives for the coordinates, or None."""
    with requests.get(settings.APIURL['osmdata']['url'], params={'lat': latitude, 'lon': longitude, 'format': 'json'},
                      headers=_HEADERS, timeout=(10, 30)) as response:
        answer = _json(response) if response.status_code == 200 else None
    name = answer.get('display_name') if isinstance(answer, dict) else None
    return name if isinstance(name, str) and name.strip() else None


def _fields(asn):
    country = asn.get('country') if isinstance(asn.get('country'), dict) else {}
    degree = asn.get('asnDegree') if isinstance(asn.get('asnDegree'), dict) else {}
    cone = asn.get('cone') if isinstance(asn.get('cone'), dict) else {}
    fields = [{'name': name, 'value': str(value)} for name, value in (
        ('Name', asn.get('asnName')), ('Rank', asn.get('rank')), ('Registry', asn.get('source')),
        ('Peers', degree.get('peer')), ('Providers', degree.get('provider')), ('Customers', degree.get('customer')))
        if value not in (None, '')]
    if country.get('iso'):
        fields.insert(1, cmdutils.country_field(country['iso'], country.get('name') or None))
    parts = [f"{cone[key]} {label}" for key, label in (('numberAsns', 'ASNs'), ('numberPrefixes', 'prefixes'),
                                                      ('numberAddresses', 'addresses')) if cone.get(key) not in (None, '')]
    if parts:
        fields.append({'name': 'Customer Cone', 'value': ', '.join(parts)})
    return fields


@cmdutils.ai_accepts(cmdutils.ASN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    value = str(params[0]).strip() if params else ''
    if not value:
        return _reply('Give `@asn` an AS number, such as `AS15169`.')
    match = _ASN.fullmatch(value)
    if not match or int(match.group(1)) > 4294967295:
        return _reply(f"ASN WHOIS: `{_cell(value)}` is not an AS number.")
    number = str(int(match.group(1)))
    shown = f"`AS{_cell(number)}`"
    try:
        with requests.get(settings.APIURL['asnwhois']['url'] + number, headers=_HEADERS, timeout=(10, 30)) as response:
            status, answer = response.status_code, _json(response)
        if status != 200:
            return _reply(f"CAIDA ASRank answered HTTP {status} to the lookup of {shown}.")
        data = answer.get('data') if isinstance(answer, dict) else None
        if not isinstance(data, dict) or 'asn' not in data:
            return _reply(f"CAIDA ASRank sent no ASN record for {shown}.")
        asn = data['asn']
        if not isinstance(asn, dict):
            return _reply(f"CAIDA ASRank has no record of {shown}.")
        fields = _fields(asn)
        latitude, longitude = asn.get('latitude'), asn.get('longitude')
        section = {'preamble': f"CAIDA ASRank for {shown}:", 'records': [{'fields': fields}]}
        if _coordinate(latitude, 90) and _coordinate(longitude, 180):
            fields.append({'name': 'Coordinates', 'value': f"{latitude}, {longitude}"})
            location = _location(latitude, longitude)
            if location:
                fields.append({'name': 'Location', 'value': location})
                section['raw_markdown'] = _ATTRIBUTION
        if not fields:
            return _reply(f"CAIDA ASRank has no record of {shown}.")
        return {'source': _SOURCE, 'responses': [section]}
    except Exception:
        log.exception("asnwhois module error")
        return _reply('The ASN WHOIS lookup failed; see the bot log for details.')
