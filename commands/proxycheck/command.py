#!/usr/bin/env python3
"""What the reply shows.

One record in three groups (Network, Location, Detections): the risk score as a
number with its `tone`, the kinds of service it is flagged and not flagged as,
the attacks seen; the country by `cmdutils.country_field()`.
"""

from commands import cmdutils
import ipaddress
import re
import requests
import urllib.parse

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

def _same_address(one, other):
    try:
        return ipaddress.ip_address(one) == ipaddress.ip_address(other)
    except ValueError:
        return False


def _cell(value):
    """A value from the API, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _text(text):
    return {'messages': [{'text': text}]}


EMAIL_RE = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
_NUMBER_RE = re.compile(r'-?\d+(\.\d+)?')


def _value(raw):
    """(the value to ask about, 'ip' or 'email'), or (None, None)."""
    query = raw.strip().lower().replace('[', '').replace(']', '')
    if EMAIL_RE.fullmatch(query):
        return query, 'email'
    if query.count(':') == 1:
        query = query.split(':')[0]    # 192.0.2.1:8080
    try:
        # Not with an IPv6 zone (fe80::1%eth0): that is any text, a backtick too, and no address on the internet.
        if '%' not in query and ipaddress.ip_address(query):
            return query, 'ip'
    except ValueError:
        pass
    return None, None


_NETWORK = (('type', 'Type'), ('hostname', 'Hostname'), ('range', 'Range'), ('asn', 'ASN'),
            ('organisation', 'Organisation'), ('provider', 'Provider'))
_FLAGS = (('proxy', 'Proxy'), ('vpn', 'VPN'), ('compromised', 'Compromised'), ('scraper', 'Scraper'), ('tor', 'Tor'),
          ('hosting', 'Hosting'), ('anonymous', 'Anonymous'), ('disposable', 'Disposable'))


def _scalar(value):
    return value is not None and value != '' and not isinstance(value, (dict, list))


def _field(fields, group, name, value, stixtype=None):
    if _scalar(value):
        field = {'name': name, 'value': value, 'group': group}
        if stixtype:
            field['stixtype'] = stixtype
        fields.append(field)


def _network(fields, network):
    for key, name in _NETWORK:
        _field(fields, 'Network', name, network.get(key), 'domain-name' if key == 'hostname' else None)


def _location(fields, location):
    for key, name in (('city_name', 'City'), ('region_name', 'Region'), ('postal_code', 'Postal Code')):
        _field(fields, 'Location', name, location.get(key))
    code, country = location.get('country_code'), location.get('country_name')
    if _scalar(code):
        fields.append(cmdutils.country_field(code, country if _scalar(country) else None, group='Location'))
    elif _scalar(country):
        fields.append({'name': 'Country', 'value': country, 'group': 'Location'})
    latitude, longitude = location.get('latitude'), location.get('longitude')
    # A map link only for two numbers.
    if all(isinstance(n, (int, float, str)) and not isinstance(n, bool) and _NUMBER_RE.fullmatch(str(n)) for n in (latitude, longitude)):
        fields.append({'name': 'Map', 'stixtype': 'x-mb:markdown', 'group': 'Location',
                       'value': f"[OpenStreetMap](https://www.openstreetmap.org/?mlat={latitude}&mlon={longitude}&zoom=12)"})
    _field(fields, 'Location', 'Timezone', location.get('timezone'))


def _detections(fields, detections, attacks):
    """The detection fields; returns the risk score when it is a number."""
    risk = detections.get('risk')
    risk = risk if isinstance(risk, (int, float)) and not isinstance(risk, bool) else None
    if risk is not None:
        fields.append({'name': 'Risk', 'value': f"{risk:g} of 100", 'group': 'Detections'})
    confidence = detections.get('confidence')
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        fields.append({'name': 'Confidence', 'value': f"{confidence:g} of 100", 'group': 'Detections'})
    flagged = [name for key, name in _FLAGS if detections.get(key) is True]
    cleared = [name for key, name in _FLAGS if detections.get(key) is False]
    if flagged or cleared:
        fields.append({'name': 'Flagged', 'value': ', '.join(flagged) or 'none', 'group': 'Detections'})
    if cleared:
        fields.append({'name': 'Not Flagged', 'value': ', '.join(cleared), 'group': 'Detections'})
    for key, name in (('first_seen', 'First Seen'), ('last_seen', 'Last Seen'), ('times_seen', 'Times Seen')):
        _field(fields, 'Detections', name, detections.get(key))
    seen = [f"{_cell(kind).replace('_', ' ')}: {count}" for kind, count in attacks.items()
            if isinstance(count, int) and not isinstance(count, bool)]
    if seen:
        fields.append({'name': 'Attacks', 'value': ', '.join(seen), 'group': 'Detections'})
    return risk


def _card(query, record):
    """The card for ProxyCheck's record of `query`."""
    def part(key):
        value = record.get(key)
        return value if isinstance(value, dict) else {}
    fields = []
    _network(fields, part('network'))
    _location(fields, part('location'))
    risk = _detections(fields, part('detections'), part('attack_history'))
    operator = part('operator').get('name')
    _field(fields, 'Detections', 'Operator', operator)
    _field(fields, 'Detections', 'Last Updated', record.get('last_updated'))
    if not fields:
        return _text(f"ProxyCheck has nothing on `{_cell(query)}`.")
    section = {'preamble': f"ProxyCheck for `{_cell(query)}`:", 'render': 'kv', 'records': [{'fields': fields}]}
    if risk is not None:
        section['tone'] = 'danger' if risk >= 75 else 'warning' if risk >= 33 else 'good'
    return {'source': 'ProxyCheck', 'responses': [section]}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': []}
    query, _ = _value(params[0])
    if not query:
        return _text('You must specify an IP address or email address!')
    headers = {'User-Agent': 'MatterBot integration for ProxyCheck v1.0'}
    # The value goes in the path. v3 does not read `ips` from a POST body: it
    # then answers about the address the request came from, the bot's own.
    apiurl = settings.APIURL['proxycheck']['url'] + urllib.parse.quote(query, safe='@:')
    if settings.APIURL['proxycheck'].get('key'):
        apiurl += f"?key={urllib.parse.quote(str(settings.APIURL['proxycheck']['key']))}"
    try:
        with requests.get(apiurl, headers=headers, timeout=(10, 30)) as response:
            status = response.status_code
            try:
                payload = response.json()
            except ValueError:
                payload = None
    except Exception:
        # Never interpolate the exception into a reply: the API key is in the
        # request URL, and an HTTP error's string carries that URL.
        log.exception("proxycheck module error")
        return _text('The ProxyCheck lookup failed; see the bot log for details.')

    said = payload.get('message') if isinstance(payload, dict) else None
    said = f": `{_cell(str(said)[:200])}`" if isinstance(said, str) and said.strip() else '.'
    if status != 200:
        return _text(f"ProxyCheck did not answer the lookup (HTTP {status}){said}")
    if not isinstance(payload, dict):
        return _text('ProxyCheck returned a non-JSON response.')
    record = payload.get(query)
    if record is None:
        # ProxyCheck may write an IPv6 address another way than it was typed.
        record = next((value for name, value in payload.items() if _same_address(name, query)), None)
    if not isinstance(record, dict):
        if said != '.':
            return _text(f"ProxyCheck did not answer about `{_cell(query)}`{said}")
        return _text(f"ProxyCheck answered, but not about `{_cell(query)}`.")
    try:
        return _card(query, record)
    except Exception:
        log.exception("proxycheck: the answer could not be read")
        return _text('The ProxyCheck lookup failed; see the bot log for details.')
