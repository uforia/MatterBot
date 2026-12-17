#!/usr/bin/env python3
"""What the reply shows.

One record: the address, the country with its flag, and a link to the place on
the map, with OpenStreetMap's attribution.
"""

import logging
import re
import requests
from commands import cmdutils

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

log = logging.getLogger('MatterBot')

_SOURCE = 'Geolookup'
_NUMBER = re.compile(r'-?[0-9]{1,3}(?:\.[0-9]{1,15})?')
_HEADERS = {'Accept': 'application/json', 'User-Agent': 'MatterBot integration for Geolookup v0.1'}
_USAGE = 'Geolookup: give a latitude from -90 to 90 and a longitude from -180 to 180, such as `@geo 52.3731 4.8926`.'
_ATTRIBUTION = '_Address data © [OpenStreetMap contributors](https://www.openstreetmap.org/copyright)._'


def _cell(value):
    """A value, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _coordinates(params):
    """(latitude, longitude) as typed, from `52.3731 4.8926` or `52.3731,4.8926`; None when they are not that."""
    words = ' '.join(str(param) for param in params).replace(',', ' ').split()
    if len(words) != 2 or not all(_NUMBER.fullmatch(word) for word in words):
        return None
    latitude, longitude = words
    return (latitude, longitude) if abs(float(latitude)) <= 90 and abs(float(longitude)) <= 180 else None


def process(command, channel, username, params, files, conn):
    coordinates = _coordinates(params)
    if not coordinates:
        return _reply(_USAGE)
    latitude, longitude = coordinates
    shown = f"latitude `{_cell(latitude)}`, longitude `{_cell(longitude)}`"
    try:
        with requests.get(settings.APIURL['osmdata']['url'], params={'lat': latitude, 'lon': longitude, 'format': 'json'},
                          headers=_HEADERS, timeout=(10, 30)) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                answer = None
        if status != 200:
            return _reply(f"OpenStreetMap answered HTTP {status} to the lookup of {shown}.")
        if not isinstance(answer, dict):
            return _reply(f"OpenStreetMap sent no JSON for {shown}.")
        address = answer.get('display_name')
        if not isinstance(address, str) or not address.strip():
            # Nominatim's answer for a place without an address, such as open sea: {"error": "Unable to geocode"}.
            return _reply(f"OpenStreetMap has no address for {shown}.")
        parts = answer.get('address') if isinstance(answer.get('address'), dict) else {}
        fields = [{'name': 'Address', 'value': address}]
        if parts.get('country_code'):
            fields.append(cmdutils.country_field(parts['country_code'], parts.get('country') or None))
        # The coordinates are numbers, checked above: safe in the link.
        fields.append({'name': 'Map', 'value': f"[OpenStreetMap](https://www.openstreetmap.org/?mlat={latitude}&mlon={longitude}#map=17/{latitude}/{longitude})",
                       'stixtype': cmdutils.MARKDOWN})
        return {'source': _SOURCE, 'responses': [{'preamble': f"OpenStreetMap address for {shown}:", 'records': [{'fields': fields}],
                                                  'raw_markdown': _ATTRIBUTION}]}
    except Exception:
        log.exception("geolookup module error")
        return _reply('The geolookup failed; see the bot log for details.')
