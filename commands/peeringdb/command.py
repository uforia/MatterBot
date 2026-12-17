#!/usr/bin/env python3
"""What the reply shows.

The network record from one request (`depth=2`), then a table with a row per
internet exchange, the most capacity first, and a table of facilities; a note
on the rows left out.
"""

from commands import cmdutils
import re
import requests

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

_SOURCE = 'PeeringDB'
_MARKDOWN = 'x-mb:markdown'
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
# A 32-bit AS number: 0 to 4294967295.
ASN_RE = re.compile(r'^(?:AS)?([0-9]{1,10})$', re.IGNORECASE)


def _normalize_asn(raw):
    match = ASN_RE.match(str(raw or '').strip())
    if not match or int(match.group(1)) > 4294967295:
        return None
    return int(match.group(1))


def _cell(value):
    """A value, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {'messages': [{'text': text}]}


def _speed(mbps):
    if not isinstance(mbps, (int, float)) or isinstance(mbps, bool) or mbps <= 0:
        return '-'
    return f"{mbps / 1000:g} Gbps" if mbps >= 1000 else f"{mbps:g} Mbps"


def _records(value):
    return [entry for entry in value if isinstance(entry, dict)] if isinstance(value, list) else []


def _network(asn, record):
    fields = [{'name': 'ASN', 'value': f"AS{asn}"}]
    name = record.get('name')
    org = record.get('org').get('name') if isinstance(record.get('org'), dict) else record.get('org_name')
    for label, value in (('Name', name), ('Also Known As', record.get('aka') if record.get('aka') != name else None),
                         ('Organisation', org), ('Network Type', record.get('info_type')),
                         ('Traffic', record.get('info_traffic')), ('Scope', record.get('info_scope')),
                         ('Ratio', record.get('info_ratio')), ('IRR AS-set', record.get('irr_as_set')),
                         ('Peering Policy', record.get('policy_general')),
                         ('IPv4 Prefixes', record.get('info_prefixes4')), ('IPv6 Prefixes', record.get('info_prefixes6'))):
        if value not in (None, '', [], {}):
            fields.append({'name': label, 'value': str(value)})
    website = str(record.get('website') or '')
    if _LINK_RE.fullmatch(website):
        fields.append({'name': 'Website', 'value': f"[{website}]({website})", 'stixtype': _MARKDOWN})
    elif website:
        fields.append({'name': 'Website', 'value': website})
    fields.append({'name': 'Reference', 'value': f"[PeeringDB AS{asn}](https://www.peeringdb.com/asn/{asn})", 'stixtype': _MARKDOWN})
    return {'preamble': f"PeeringDB record for `{_cell(f'AS{asn}')}`:", 'records': [{'fields': fields}]}


def _table(paragraph, rows, limit, what):
    section = {'paragraph': paragraph, 'render': 'table', 'records': rows[:limit]}
    if len(rows) > limit:
        section['raw_markdown'] = f"_{limit} of {len(rows)} {what} are shown._"
    return section


def _mbps(port):
    speed = port.get('speed')
    return speed if isinstance(speed, (int, float)) and not isinstance(speed, bool) and speed > 0 else 0


def _exchanges(ports, limit):
    """One row per internet exchange the network has ports at, the most capacity first."""
    exchanges = {}
    for port in ports:
        exchanges.setdefault(port.get('ix_id') or port.get('name'), []).append(port)
    rows = []
    for group in sorted(exchanges.values(), key=lambda group: (-sum(_mbps(port) for port in group), str(group[0].get('name') or ''))):
        rows.append({'fields': [
            {'name': 'Exchange', 'value': str(group[0].get('name') or '-')},
            {'name': 'Ports', 'value': str(len(group))},
            {'name': 'Speed', 'value': _speed(sum(_mbps(port) for port in group))},
            {'name': 'IPv4', 'value': ', '.join(str(port['ipaddr4']) for port in group if port.get('ipaddr4')) or '-'},
            {'name': 'IPv6', 'value': ', '.join(str(port['ipaddr6']) for port in group if port.get('ipaddr6')) or '-'}]})
    return _table('Internet exchanges, the most capacity first', rows, limit, 'exchanges')


def _facilities(facilities, limit):
    facilities = sorted(facilities, key=lambda fac: tuple(str(fac.get(key) or '') for key in ('country', 'city', 'name')))
    rows = [{'fields': [{'name': 'Facility', 'value': str(fac.get('name') or '-')},
                        {'name': 'City', 'value': str(fac.get('city') or '-')},
                        {'name': 'Country', 'value': str(fac.get('country') or '-')}]} for fac in facilities]
    return _table('Facilities', rows, limit, 'facilities')


@cmdutils.ai_accepts(cmdutils.ASN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _reply('Give `@peeringdb` an AS number, such as `AS15169`.')
    asn = _normalize_asn(params[0])
    if asn is None:
        return _reply(f"PeeringDB: `{_cell(params[0])}` is not an AS number.")
    shown = f"`{_cell(f'AS{asn}')}`"
    cfg = settings.APIURL['peeringdb']
    key = str(cfg.get('key') or '')
    headers = {'Accept': 'application/json', 'User-Agent': 'MatterBot PeeringDB module'}
    if key and not key.startswith('<'):
        headers['Authorization'] = f'Api-Key {key}'
    try:
        # depth=2 puts the network's exchange ports and facilities in the same answer.
        with requests.get(str(cfg['url']).rstrip('/') + '/net', params={'asn': asn, 'depth': 2}, headers=headers,
                          allow_redirects=False, timeout=(10, 30)) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                answer = None
        if status in (401, 403):
            return _reply(f"PeeringDB refused the key (HTTP {status}): clear `key` in `settings.py`, or set a valid one.")
        if status == 429:
            return _reply('PeeringDB: rate-limited (HTTP 429). Try again later, or set an API key.')
        # PeeringDB answers 404, `{"data": [], "meta": {"error": "Entity not found"}}`, for an ASN it has no record of.
        if status == 404:
            return _reply(f"PeeringDB has no network record for {shown}.")
        if status != 200:
            return _reply(f"PeeringDB answered HTTP {status} to the lookup of {shown}.")
        if not isinstance(answer, dict) or not isinstance(answer.get('data'), list):
            return _reply(f"PeeringDB sent no network record for {shown}.")
        records = _records(answer['data'])
        if not records:
            return _reply(f"PeeringDB has no network record for {shown}.")
        record = records[0]
        responses = [_network(asn, record)]
        ports, facilities = _records(record.get('netixlan_set')), _records(record.get('netfac_set'))
        if ports:
            responses.append(_exchanges(ports, max(1, int(settings.MAX_IX))))
        if facilities:
            responses.append(_facilities(facilities, max(1, int(settings.MAX_FAC))))
        return {'source': _SOURCE, 'responses': responses}
    except Exception:
        log.exception("peeringdb module error")
        return _reply('The PeeringDB lookup failed; see the bot log for details.')
