#!/usr/bin/env python3
"""What the reply shows.

`ssid`: the wireless networks WiGLE has whose name contains the text given (or
matches it, with WiGLE's `%` and `_` wildcards), as a table: BSSID, SSID,
encryption, channel, location, place and the day last seen, at most
`MAX_RESULTS` rows. `bssid`: WiGLE's record of one access point: its name,
type, encryption, channel, the days first and last seen, its address and
location with a map link, and how many observations WiGLE has.
"""

import re
import requests
from requests.auth import HTTPBasicAuth

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging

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

_SOURCE = 'WiGLE'
_FAILED = 'The WiGLE lookup failed; see the bot log for details.'
_MARKDOWN = 'x-mb:markdown'
# MAC accepted in colon, dash, or compact form. Output normalised to colon
# form (uppercase), which is what WiGLE prefers.
BSSID_RE = re.compile(r'^([0-9A-Fa-f]{2})[:-]?([0-9A-Fa-f]{2})[:-]?([0-9A-Fa-f]{2})[:-]?([0-9A-Fa-f]{2})[:-]?([0-9A-Fa-f]{2})[:-]?([0-9A-Fa-f]{2})$')
# SSIDs: 1-32 chars, printable. WiGLE accepts pretty much anything as a
# search term but we drop control chars + cap length to keep the request
# bounded.
SSID_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,32}$')
# What WiGLE's status codes mean (https://api.wigle.net/swagger.json, network/search and network/detail).
_STATUS = {
    400: 'WiGLE refused the request (HTTP 400).',
    401: 'WiGLE: authentication failed — check `name` / `token`.',
    402: 'WiGLE: the account has no balance for a commercial query (HTTP 402).',
    403: 'WiGLE: this account may not use this lookup (HTTP 403).',
    410: 'WiGLE: the query failed (HTTP 410).',
    429: 'WiGLE: too many queries today (HTTP 429).',
}
_STRIP_RE = re.compile('[`|\n\r\'"]')


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _setting(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _normalize_bssid(raw):
    m = BSSID_RE.match((raw or '').strip())
    return ':'.join(g.upper() for g in m.groups()) if m else None


def _normalize_ssid(raw):
    q = (raw or '').strip()
    return q if q and SSID_RE.match(q) else None


def _coordinate(value, bound):
    """A latitude or longitude WiGLE gives, as a float within ±bound, or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not -bound <= value <= bound:
        return None
    return float(value)


def _place(record):
    street = ' '.join(str(record.get(key) or '') for key in ('road', 'housenumber')).strip()
    town = ' '.join(str(record.get(key) or '') for key in ('postalcode', 'city')).strip()
    return ', '.join(part for part in (street, town, str(record.get('region') or ''), str(record.get('country') or ''))
                     if part)


def _day(value):
    return str(value or '')[:10]


def _row(record):
    lat, lon = _coordinate(record.get('trilat'), 90), _coordinate(record.get('trilong'), 180)
    return {'fields': [
        {'name': 'BSSID', 'value': record.get('netid') or '', 'stixtype': 'mac-addr'},
        {'name': 'SSID', 'value': record.get('ssid') or ''},
        {'name': 'Encryption', 'value': record.get('encryption') or ''},
        {'name': 'Channel', 'value': record.get('channel') or ''},
        {'name': 'Location', 'value': f'{lat:.4f},{lon:.4f}' if lat is not None and lon is not None else ''},
        {'name': 'Place', 'value': ', '.join(str(record.get(key)) for key in ('city', 'country') if record.get(key))},
        {'name': 'Last seen', 'value': _day(record.get('lasttime') or record.get('lastupdt'))},
    ]}


def _search(ssid, pattern, payload):
    results = [record for record in payload.get('results') or () if isinstance(record, dict)]
    shown_name = _plain(ssid, 40)
    if not results:
        return _text(f"WiGLE has no networks named like `{shown_name}`.")
    total = payload.get('totalResults')
    total = total if isinstance(total, int) and not isinstance(total, bool) and total > len(results) else len(results)
    shown = results[:_setting('MAX_RESULTS', 8)]
    count = f'{len(shown)} of {total}' if total > len(shown) else str(total)
    how = 'named like' if pattern == ssid else 'with a name containing'
    return {'source': _SOURCE, 'responses': [{
        'preamble': f"WiGLE networks {how} `{shown_name}` ({count}):",
        'records': [_row(record) for record in shown],
        'render': 'table',
    }]}


def _detail(bssid, payload):
    results = payload.get('results')
    record = next((item for item in results if isinstance(item, dict)), None) if isinstance(results, list) else None
    if not record:
        return _text(f"WiGLE has no record for BSSID `{bssid}`.")
    fields = [{'name': 'BSSID', 'value': bssid, 'stixtype': 'mac-addr'}]
    for key, name in (('ssid', 'SSID'), ('type', 'Type'), ('encryption', 'Encryption'), ('channel', 'Channel'),
                      ('frequency', 'Frequency (MHz)')):
        if record.get(key) not in (None, ''):
            fields.append({'name': name, 'value': record[key]})
    for key, name in (('firsttime', 'First seen'), ('lasttime', 'Last seen')):
        if record.get(key):
            fields.append({'name': name, 'value': _day(record[key])})
    place = _place(record)
    if place:
        fields.append({'name': 'Address', 'value': place})
    lat, lon = _coordinate(record.get('trilat'), 90), _coordinate(record.get('trilong'), 180)
    if lat is not None and lon is not None:
        fields.append({'name': 'Location', 'value': f'{lat:.5f},{lon:.5f}'})
        fields.append({'name': 'Map', 'stixtype': _MARKDOWN, 'value':
                       f'[OpenStreetMap](https://www.openstreetmap.org/?mlat={lat:.5f}&mlon={lon:.5f}#map=18/{lat:.5f}/{lon:.5f})'})
    observations = record.get('locationData')
    if isinstance(observations, list) and observations:
        fields.append({'name': 'Observations', 'value': len(observations)})
    return {'source': _SOURCE, 'responses': [{
        'preamble': f"WiGLE record for BSSID `{bssid}`:", 'records': [{'fields': fields}], 'render': 'kv'}]}


def _refused(payload):
    """WiGLE's own reason when it says the request did not succeed, or None."""
    if not isinstance(payload, dict) or payload.get('success') is not False:
        return None
    return _text(f"WiGLE refused the request: `{_plain(payload.get('message') or 'no reason given', 160)}`.")


def process(command, channel, username, params, files, conn):
    if not params:
        return _text("Usage: `@wigle [ssid|bssid] <value>`.")

    # A subcommand takes the rest as its value; without one, a MAC address is a BSSID and anything else an SSID.
    if params[0].lower() in ('ssid', 'bssid') and len(params) >= 2:
        sub, raw_value = params[0].lower(), ' '.join(params[1:])
    else:
        raw_value = ' '.join(params)
        sub = 'bssid' if _normalize_bssid(raw_value) else 'ssid'
    normalized = _normalize_bssid(raw_value) if sub == 'bssid' else _normalize_ssid(raw_value)
    if not normalized:
        wants = 'a MAC address' if sub == 'bssid' else 'a network name of 1 to 32 characters'
        return _text(f"WiGLE {sub} takes {wants}.")

    cfg = getattr(settings, 'APIURL', {}).get('wigle', {})
    api_name = cfg.get('name') or ''
    api_token = cfg.get('token') or ''
    base = (cfg.get('url') or 'https://api.wigle.net/api/v2/').rstrip('/') + '/'
    for value in (api_name, api_token):
        if not isinstance(value, str) or not value or value.startswith('<'):
            return _text('WiGLE is not configured. Set `name` and `token` in `settings.py` (https://wigle.net/).')

    if sub == 'bssid':
        url, params_q = base + 'network/detail', {'netid': normalized}
    else:
        # `ssidlike` takes SQL-like wildcards (% any text, _ any character) and otherwise matches the whole name:
        # a name without a % is searched as a part of the name.
        pattern = normalized if '%' in normalized else f'%{normalized}%'
        url = base + 'network/search'
        params_q = {'ssidlike': pattern, 'resultsPerPage': min(max(_setting('MAX_RESULTS', 8), 10), 100)}
    try:
        resp = requests.get(url, params=params_q, headers={'Accept': settings.CONTENTTYPE,
                                                           'User-Agent': 'MatterBot WiGLE module'},
                            auth=HTTPBasicAuth(api_name, api_token), allow_redirects=False, timeout=(10, 30))
    except requests.RequestException:
        log.exception("wigle request failed")
        return _text(_FAILED)
    status = resp.status_code
    try:
        payload = resp.json()
    except ValueError:
        payload = None

    if sub == 'bssid' and status == 404:
        return _text(f"WiGLE has no record for BSSID `{normalized}`.")
    refused = _refused(payload)
    if refused:
        return refused
    if status != 200:
        return _text(_STATUS.get(status, f"WiGLE returned HTTP {int(status)}."))
    if not isinstance(payload, dict):
        return _text('WiGLE: unrecognised response shape.')
    try:
        return _detail(normalized, payload) if sub == 'bssid' else _search(normalized, pattern, payload)
    except Exception:
        log.exception("wigle reply failed")
        return _text(_FAILED)
