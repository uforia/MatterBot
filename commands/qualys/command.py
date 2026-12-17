#!/usr/bin/env python3
"""What the reply shows.

`ip` and `host` as a field/value record per asset (names, addresses, hardware,
OS, services, tags, TruRisk score, criticality), at most `MAX_ASSETS`, the
assets as a JSON upload; `software` as a table of product versions and how many
installs each has, at most `MAX_ROWS`, read over at most `MAX_PAGES` pages,
every install as a CSV upload.
"""

from commands import cmdutils
import collections
import csv
import datetime
import io
import ipaddress
import json
import re
import requests
import sys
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

# Qualys CyberSecurity Asset Management (CSAM), API v2: a JWT from /auth, then a
# POST of JSON filters to /rest/2.0/search/am/asset
# (https://docs.qualys.com/en/csam/latest/mergedProjects/csam_api/asset_host_data/get_host_details_of_all_assets.htm).
SEARCH_PATH = 'search/am/asset'
QUERYTYPES = {'ip': 'ip', 'host': 'host', 'software': 'software', 'sw': 'software', 'publisher': 'software', 'domain': 'domain'}
HOSTNAME_RE = re.compile(r'^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$')
_STRIP_RE = re.compile('[`|\n\r\'"]')
# Tags that Qualys puts on every agent's asset; the software CSV leaves them out.
_ROUTINE_TAGS = ('Cloud Agent', 'ScanTime')
USAGE = 'Usage: `@qualys <ip|host|software> <value>`, or a bare IP address. `sw` and `publisher` are `software`.'


class _Refused(Exception):
    """Qualys answered, but not with what was asked for. The text is for the channel."""


def _plain(value, limit=100):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _text(value, limit=None):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ''
    text = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())
    return text[:limit] + '…' if limit and len(text) > limit else text


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _limit(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _configured(api):
    return all(isinstance(api.get(name), str) and api[name] and not api[name].startswith('<') for name in ('username', 'password'))


def _token(api):
    """A JWT from Qualys's /auth, or None."""
    data = urllib.parse.urlencode({'username': api['username'], 'password': api['password'], 'token': 'true'})
    response = requests.post(api['jwt'], headers={'Content-Type': 'application/x-www-form-urlencoded'}, data=data,
                             timeout=(10, 30))
    token = response.content.decode('utf-8', 'replace').strip()
    if not 200 <= response.status_code < 300 or not token or 'Authentication Failure' in token:
        return None
    return token


def _search_url(api):
    """The asset search. A settings.py may name the API's base, as the defaults once did, or the search itself."""
    url = api['am']
    return url if SEARCH_PATH in url else url.rstrip('/') + '/' + SEARCH_PATH


def _filters(querytype, query):
    if querytype == 'ip':
        return {'filters': [{'field': 'interfaces.address', 'operator': 'EQUALS', 'value': query.lower()}]}
    if querytype == 'host':
        return {'filters': [{'field': 'asset.name', 'operator': 'EQUALS', 'value': query.lower()},
                            {'field': 'asset.name', 'operator': 'CONTAINS', 'value': query.upper()}], 'operation': 'OR'}
    return {'filters': [{'field': 'software.' + name, 'operator': 'CONTAINS', 'value': query.lower()}
                        for name in ('name', 'product', 'publisher')], 'operation': 'OR'}


def _search(url, headers, body):
    response = requests.post(url, headers=headers, data=body, timeout=(10, 60))
    if not response.content.strip() and response.status_code == 200:
        return {}
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        if response.status_code != 200:
            raise _Refused('Qualys answered with HTTP %s.' % (response.status_code,))
        raise _Refused('Qualys answered with something that is not a JSON object.')
    code = answer.get('responseCode')
    if response.status_code != 200 or (isinstance(code, str) and code.lower() != 'success'):
        raw = answer.get('responseMessage')
        said = _plain(raw if isinstance(raw, str) else '', 200)
        raise _Refused('Qualys did not return a successful result%s.' % (': `%s`' % (said,) if said else '',))
    return answer


def _assets(answer):
    return _list(_dict(answer.get('assetListData')).get('asset'))


def _more(answer):
    return str(answer.get('hasMore')).strip() == '1'


def _all_pages(url, headers, body, answer):
    """The assets of every page, and whether Qualys still has more: the bot stops after MAX_PAGES."""
    assets, seen = _assets(answer), set()
    while _more(answer) and len(seen) + 1 < _limit('MAX_PAGES', 50):
        last = _text(answer.get('lastSeenAssetId'))
        if not last.isdigit() or last in seen:
            break
        seen.add(last)
        answer = _search(url + '&lastSeenAssetId=' + last, headers, body)
        assets += _assets(answer)
    return assets, _more(answer)


def _tags(asset):
    return sorted({_text(tag.get('tagName'), 100) for tag in _list(_dict(asset.get('tagList')).get('tag'))} - {''})


def _services(asset):
    services = []
    for port in _list(_dict(asset.get('openPortListData')).get('openPort')):
        number, protocol = _text(port.get('port'), 5), _text(port.get('protocol'), 10)
        if number:
            service = '%s/%s %s' % (number, protocol, _text(port.get('detectedService'), 40))
            services.append((protocol, int(number) if number.isdigit() else 0, service.strip()))
    names = [service for _, _, service in sorted(services)]
    return ', '.join(names[:30]) + (' (+%d)' % (len(names) - 30,) if len(names) > 30 else '')


def _asset_fields(asset):
    fields = []
    if _text(asset.get('assetName'), 200):
        fields.append({'name': 'Name', 'value': _text(asset.get('assetName'), 200)})
    dns = _text(asset.get('dnsName'), 253)
    if dns:
        fields.append({'name': 'Host Name', 'value': dns, **({'stixtype': 'domain-name'} if HOSTNAME_RE.match(dns) else {})})
    address = _ip(_text(asset.get('address')))
    if address:
        fields.append({'name': 'IP Address', 'value': str(address), 'stixtype': 'ipv%d-addr' % (address.version,)})
    others = {_ip(_text(interface.get(key)))
              for interface in _list(_dict(asset.get('networkInterfaceListData')).get('networkInterface'))
              for key in ('addressIpV4', 'addressIpV6')} - {None, address}
    if others:
        fields.append({'name': 'Other Addresses', 'value': ', '.join(str(other) for other in sorted(others, key=lambda a: (a.version, a)))})
    hardware = _dict(asset.get('hardware'))
    kind, maker = _text(hardware.get('category2'), 60), _text(hardware.get('manufacturer'), 60)
    if kind or maker:
        fields.append({'name': 'Hardware', 'value': '%s (%s)' % (kind, maker) if kind and maker else kind or maker})
    for name, value in (('OS', _text(_dict(asset.get('operatingSystem')).get('osName'), 120)), ('Services', _services(asset)),
                        ('Tags', ', '.join(_tags(asset))), ('TruRisk Score', _text(asset.get('riskScore'), 10)),
                        ('Criticality', _text(_dict(asset.get('criticality')).get('score'), 10)),
                        ('Last Update', _text(asset.get('sensorLastUpdatedDate'), 40))):
        if value:
            fields.append({'name': name, 'value': value})
    return fields


def _asset_sections(querytype, query, assets, more):
    most = _limit('MAX_ASSETS', 10)
    sections = []
    for number, asset in enumerate(assets[:most], 1):
        fields = _asset_fields(asset) or [{'name': 'Name', 'value': '-'}]
        section = {'render': 'kv', 'records': [{'fields': fields}]}
        if len(assets) > 1:
            section['paragraph'] = 'Asset %d of %d' % (number, len(assets))
        sections.append(section)
    quoted = _plain(query, 100)
    sections[0]['preamble'] = 'Qualys %s search for `%s`: %d asset%s.' % (
        querytype, quoted, len(assets), '' if len(assets) == 1 else 's')
    notes = (['_The JSON file has all %d._' % (len(assets),)] if len(assets) > most else []) + \
        (['_Qualys has more assets than it sent._'] if more else [])
    if notes:
        sections[-1]['raw_markdown'] = ' '.join(notes)
    return sections


def _software(assets, query):
    """The CSV of every matching install, and the count of each product's versions."""
    rows, counts = [], collections.OrderedDict()
    for asset in assets:
        tags = ','.join(tag for tag in _tags(asset) if not any(routine in tag for routine in _ROUTINE_TAGS))
        for software in _list(_dict(asset.get('softwareListData')).get('software')):
            name = _text(software.get('discoveredName')) or _text(software.get('fullName'))
            product = _STRIP_RE.sub(' ', name.lower().title())
            if not product or query.lower() not in product.lower():
                continue
            version = _text(software.get('version')) or 'Unknown'
            rows.append([_text(asset.get('address')), _text(asset.get('dnsName')), _text(asset.get('assetName')), product, version, tags])
            versions = counts.setdefault(product, {})
            versions[version] = versions.get(version, 0) + 1
    return rows, counts


def _software_sections(query, assets, more, counts):
    table = [{'fields': [{'name': 'Product', 'value': _text(product, 120)}, {'name': 'Version', 'value': _text(version, 60)},
                         {'name': 'Count', 'value': str(count)}]}
             for product in sorted(counts)
             for version, count in sorted(counts[product].items(), key=lambda item: item[1], reverse=True)]
    shown = table[:_limit('MAX_ROWS', 50)]
    quoted = _plain(query, 100)
    section = {'preamble': 'Qualys software search for `%s`: %d asset%s.' % (quoted, len(assets), '' if len(assets) == 1 else 's'),
               'render': 'table', 'records': shown}
    notes = (['_The CSV file has all %d versions._' % (len(table),)] if len(table) > len(shown) else []) + \
        (['_Qualys has more assets than the bot asked for (`MAX_PAGES`)._'] if more else [])
    if notes:
        section['raw_markdown'] = ' '.join(notes)
    return [section]


def _csv(rows):
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator='\n')
    writer.writerow(['IP Address', 'Hostname', 'Asset Name', 'Product', 'Version', 'Tags'])
    writer.writerows(rows)
    return out.getvalue().encode('utf-8')


def _query(querytype, params):
    """The value to search for, or a message about it."""
    if querytype == 'ip':
        raw = params[1] if len(params) == 2 else ''
        address = _ip(raw.strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':'))
        if not address:
            quoted = _plain(' '.join(params[1:]))
            return None, 'Qualys: `%s` is not an IP address.' % (quoted,) if quoted else 'Usage: `@qualys ip <IP address>`.'
        return str(address), None
    query = ' '.join(params[1:]).strip()
    if not query:
        return None, 'Usage: `@qualys software <name>`.' if querytype == 'software' else 'Usage: `@qualys host <host name>`.'
    return query, None


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': USAGE}]}
    querytype = QUERYTYPES.get(params[0].lower())
    if not querytype and len(params) == 1:
        # A bare indicator, with no query type: what the AI analyst sends, and a shortcut for people.
        bare = {cmdutils.IP: 'ip', cmdutils.DOMAIN: 'domain'}.get(cmdutils.classify(params[0])[1])
        if bare:
            querytype, params = bare, [bare, params[0]]
    if not querytype:
        return {'messages': [{'text': 'Qualys: unknown query type `%s`. %s' % (_plain(params[0], 30), USAGE)}]}
    if querytype == 'domain':
        return {'messages': [{'text': 'Qualys: the domain search is not implemented, because of how the Qualys API handles '
                                      'external (EASM) assets. Search by `host` instead.'}]}
    query, refused = _query(querytype, params)
    if refused:
        return {'messages': [{'text': refused}]}
    api = settings.APIURL['qualys']
    if not _configured(api):
        return {'messages': [{'text': 'Qualys is not configured. Set `username` and `password` in `settings.py`.'}]}
    try:
        token = _token(api)
        if not token:
            return {'messages': [{'text': 'The Qualys module could not obtain a valid JWT token. '
                                          'Check your credentials and/or subscription permissions.'}]}
        headers = {'Accept': settings.CONTENTTYPE, 'Content-Type': settings.CONTENTTYPE, 'Authorization': 'Bearer %s' % (token,)}
        url = _search_url(api) + ('?includeFields=assetName,dnsName,address,software,tag' if querytype == 'software' else '')
        body = json.dumps(_filters(querytype, query))
        answer = _search(url, headers, body)
        assets, more = _all_pages(url, headers, body, answer) if querytype == 'software' else (_assets(answer), _more(answer))
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("qualys module error")
        return {'messages': [{'text': 'The Qualys lookup failed; see the bot log for details.'}]}
    quoted = _plain(query, 100)
    if not assets:
        return {'messages': [{'text': 'No Qualys assets were found for %s `%s`.' % (querytype, quoted)}]}
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    if querytype == 'software':
        rows, counts = _software(assets, query)
        if not rows:
            return {'messages': [{'text': 'Qualys found %d asset%s for `%s`, but no software whose name contains it.'
                                          % (len(assets), '' if len(assets) == 1 else 's', quoted)}]}
        name = re.sub(r'[^A-Za-z0-9._-]+', '_', query)[:40].strip('._') or 'query'
        return {'source': 'Qualys', 'responses': _software_sections(query, assets, more, counts),
                'uploads': [{'filename': 'qualys-software-%s-%s.csv' % (name, stamp), 'bytes': _csv(rows)}]}
    return {'source': 'Qualys', 'responses': _asset_sections(querytype, query, assets, more),
            'uploads': [{'filename': 'qualys-%s-%s.json' % (querytype, stamp), 'bytes': json.dumps(assets, indent=1).encode('utf-8')}]}


if __name__ == '__main__':
    process('command', 'channel', 'username', sys.argv[1:], 'files', 'conn')
