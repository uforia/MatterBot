#!/usr/bin/env python3
"""What the reply shows.

The community answer as one record (classification, name, last seen, a link
only to the GreyNoise Visualizer), `tone` from the classification; `ipcontext`,
`ipquick` and `riot` as one record in the groups Internet Scanner, Network and
Business Service, with the tags as a table and what the address scanned.
"""

from commands import cmdutils
import ipaddress
import random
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

QUERYTYPES = {
    'community':    '/v3/community/',
    'ipcontext':    '/v3/ip/',
    'ipquick':      '/v3/ip/',
    'riot':         '/v3/ip/',
    'gnql':         '/v2/experimental/gnql',
    'gnqlstats':    '/v2/experimental/gnql/stats',
    'timeline':     '/v3/noise/ips/',
    'similarity':   '/v3/similarity/ips/',
    'ping':         '/ping',
}
# GreyNoise's classifications (https://docs.greynoise.io/docs/community-response), as the card's colour.
_TONES = {'malicious': 'danger', 'suspicious': 'warning', 'benign': 'good'}
# A community answer's link to the address on the GreyNoise Visualizer.
_LINK_RE = re.compile(r'https://viz\.greynoise\.io/[A-Za-z0-9._:/-]+')
MAX_TAGS = 25
MAX_VALUES = 20


class _Refused(Exception):
    """GreyNoise answered with a status no lookup can use; the text is for the channel."""


def _plain(value):
    """A value from GreyNoise as text for the module's own messages: no backtick, pipe or line break."""
    return re.sub(r'[`|\r\n]', ' ', str(value)).strip()


def _address(value):
    """The IP address typed (`[1.2.3.4]`, `1.2.3[.]4`), or None. An IPv6 zone is no address here."""
    value = value.strip().strip('`').replace('[', '').replace(']', '')
    if '%' in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _typed_ip(value):
    field = {'name': 'IP Address', 'value': str(value)}
    try:
        field['stixtype'] = 'ipv4-addr' if ipaddress.ip_address(str(value)).version == 4 else 'ipv6-addr'
    except ValueError:
        pass
    return field


def _yes_no(value):
    return 'yes' if value is True else 'no' if value is False else None


def _strings(values, limit=MAX_VALUES):
    found = [str(value) for value in values or [] if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip()]
    return ', '.join(found[:limit]) + (f' …(+{len(found) - limit} more)' if len(found) > limit else '')


def _get(endpoint, headers, querytype):
    """The answer to one lookup. 200 and 404 are answers; anything else is said in the channel.

    A status the branches did not expect used to add no message at all: the v2
    addresses answer 410 since GreyNoise retired them, and the user saw nothing.
    """
    response = requests.get(endpoint, headers=headers, timeout=(10, 30), allow_redirects=False)
    status = response.status_code
    if status in (200, 404):
        return response
    try:
        said = response.json().get('message')
    except Exception:
        said = None
    said = re.sub(r'[`\r\n|]', ' ', said).strip()[:200] if isinstance(said, str) else ''
    if status in (401, 403):
        text = f"GreyNoise refused the `{_plain(querytype)}` lookup for this API key (HTTP {status})"
    elif status == 410:
        text = f"GreyNoise has retired the address the `{_plain(querytype)}` lookup uses (HTTP 410)"
    elif status == 429:
        text = "GreyNoise is rate-limiting this API key (HTTP 429)"
    else:
        text = f"GreyNoise did not answer the `{_plain(querytype)}` lookup (HTTP {status})"
    raise _Refused(text + (f": `{said}`" if said else '.'))


def _json(response, querytype):
    try:
        answer = response.json()
    except ValueError:
        raise _Refused(f"GreyNoise answered the `{querytype}` lookup with something that is not JSON (HTTP {response.status_code}).")
    if not isinstance(answer, dict):
        raise _Refused(f"GreyNoise answered the `{querytype}` lookup without a record (HTTP {response.status_code}).")
    return answer


def _card(preamble, fields, tone=None, more=()):
    first = {'preamble': preamble, 'render': 'kv', 'records': [{'fields': fields}]}
    if tone:
        first['tone'] = tone
    return {'source': 'GreyNoise', 'responses': [first] + list(more)}


def _community(ip, answer):
    """GET /v3/community/<address>: a 404 is GreyNoise saying it has not seen the address."""
    fields = [_typed_ip(answer.get('ip') or ip)]
    for key, name in (('noise', 'Noise'), ('riot', 'RIOT')):
        if _yes_no(answer.get(key)):
            fields.append({'name': name, 'value': _yes_no(answer[key])})
    for key, name in (('classification', 'Classification'), ('name', 'Name'), ('last_seen', 'Last Seen'), ('message', 'Message')):
        if isinstance(answer.get(key), str) and answer[key].strip():
            fields.append({'name': name, 'value': answer[key]})
    link = answer.get('link')
    if isinstance(link, str) and _LINK_RE.fullmatch(link):
        fields.append({'name': 'Link', 'value': f'[GreyNoise Visualizer]({link})', 'stixtype': 'x-mb:markdown'})
    return _card(f"GreyNoise community lookup for `{_plain(ip)}`:", fields, _TONES.get(str(answer.get('classification')).lower()))


def _service_fields(service, restricted, full):
    """GreyNoise's "business service" record of an address, which v2 called RIOT."""
    group = 'Business Service'
    found = service.get('found')
    if found is True:
        fields = [{'name': 'RIOT', 'value': 'yes (benign)', 'group': group}]
        keys = (('name', 'Service'), ('category', 'Category'), ('trust_level', 'Trust Level'))
        if full:
            keys += (('description', 'Description'), ('last_updated', 'Last Updated'))
        return fields + [{'name': name, 'value': str(service[key]), 'group': group} for key, name in keys if service.get(key)]
    if found is False:
        return [{'name': 'RIOT', 'value': 'no', 'group': group}]
    if 'business_service_intelligence' in restricted:
        # The answer lists what the key's plan leaves out; this is not "not in RIOT".
        return [{'name': 'RIOT', 'value': 'not included in the plan of this API key', 'group': group}]
    return [{'name': 'RIOT', 'value': 'unknown', 'group': group}]


def _scanner_fields(scanner, full):
    """GreyNoise's "internet scanner" record of an address, which v2 called noise."""
    group = 'Internet Scanner'
    if scanner.get('found') is not True:
        return [{'name': 'Noise', 'value': 'no (not observed scanning the Internet)', 'group': group}]
    fields = [{'name': 'Noise', 'value': 'yes', 'group': group}]
    if scanner.get('classification'):
        fields.append({'name': 'Classification', 'value': str(scanner['classification']), 'group': group})
    if not full:
        return fields
    for key, name in (('actor', 'Actor'), ('first_seen', 'First Seen'), ('last_seen', 'Last Seen')):
        if scanner.get(key):
            fields.append({'name': name, 'value': str(scanner[key]), 'group': group})
    for key, name in (('spoofable', 'Spoofable'), ('vpn', 'VPN'), ('tor', 'Tor Exit Node')):
        if _yes_no(scanner.get(key)):
            fields.append({'name': name, 'value': _yes_no(scanner[key]), 'group': group})
    if scanner.get('vpn_service'):
        fields.append({'name': 'VPN Service', 'value': str(scanner['vpn_service']), 'group': group})
    group = 'Network'
    metadata = scanner.get('metadata') if isinstance(scanner.get('metadata'), dict) else {}
    for key, name in (('asn', 'ASN'), ('organization', 'Organisation'), ('category', 'Category'), ('rdns', 'Reverse DNS'), ('os', 'OS')):
        if metadata.get(key):
            field = {'name': name, 'value': str(metadata[key]), 'group': group}
            if key == 'rdns':
                field['stixtype'] = 'domain-name'
            fields.append(field)
    if metadata.get('source_country_code') or metadata.get('source_country'):
        fields.append(cmdutils.country_field(metadata.get('source_country_code') or '', metadata.get('source_country'), group=group))
    if metadata.get('source_city'):
        fields.append({'name': 'City', 'value': str(metadata['source_city']), 'group': group})
    targets = _strings(metadata.get('destination_countries'))
    if targets:
        fields.append({'name': 'Target Countries', 'value': targets, 'group': group})
    return fields


def _activity(scanner):
    """What GreyNoise saw the address do: its tags as a table, and what it scanned."""
    sections = []
    tags = [tag for tag in scanner.get('tags') or [] if isinstance(tag, dict) and tag.get('name')]
    if tags:
        # Each tag says what GreyNoise makes of it: malicious, suspicious, benign or unknown.
        rank = {'malicious': 0, 'suspicious': 1, 'unknown': 2, 'benign': 3}
        tags.sort(key=lambda tag: (rank.get(str(tag.get('intention')).lower(), 2), str(tag['name'])))
        shown = tags[:MAX_TAGS]
        table = {'paragraph': f"Tags ({len(shown)} of {len(tags)})", 'render': 'table', 'records': [
            {'fields': [{'name': 'Tag', 'value': str(tag['name'])},
                        {'name': 'Intention', 'value': str(tag.get('intention') or 'unknown')},
                        {'name': 'Category', 'value': str(tag.get('category') or '-')}]} for tag in shown]}
        if len(tags) > len(shown):
            table['raw_markdown'] = '_GreyNoise lists more tags for this address._'
        sections.append(table)
    raw = scanner.get('raw_data') if isinstance(scanner.get('raw_data'), dict) else {}
    http = raw.get('http') if isinstance(raw.get('http'), dict) else {}
    ports = [f"{scan.get('port')}/{str(scan.get('protocol')).lower()}" for scan in raw.get('scan') or []
             if isinstance(scan, dict) and scan.get('port')]
    fields = []
    for name, values in (('CVEs', scanner.get('cves')), ('Ports Scanned', ports), ('Web Paths', http.get('path')),
                         ('User Agents', http.get('useragent')),
                         ('JA3', sorted({str(e.get('fingerprint')).lower() for e in raw.get('ja3') or [] if isinstance(e, dict) and e.get('fingerprint')})),
                         ('HASSH', sorted({str(e.get('fingerprint')).lower() for e in raw.get('hassh') or [] if isinstance(e, dict) and e.get('fingerprint')}))):
        text = _strings(values)
        if text:
            fields.append({'name': name, 'value': text})
    if fields:
        sections.append({'paragraph': 'Seen scanning', 'render': 'kv', 'records': [{'fields': fields}]})
    return sections


def _v3(querytype, ip, answer):
    """GET /v3/ip/<address> as one of the three lookups it replaced.

    v3 answers with two records for an address: what GreyNoise saw it do as a
    scanner (v2: /v2/noise/context and /v2/noise/quick) and whether it is a
    known business service (v2: /v2/riot).
    """
    service = answer.get('business_service_intelligence') if isinstance(answer.get('business_service_intelligence'), dict) else {}
    scanner = answer.get('internet_scanner_intelligence') if isinstance(answer.get('internet_scanner_intelligence'), dict) else {}
    request = answer.get('request_metadata') if isinstance(answer.get('request_metadata'), dict) else {}
    restricted = {field for field in request.get('restricted_fields') or [] if isinstance(field, str)}
    fields = [_typed_ip(answer.get('ip') or ip)]
    if querytype != 'riot':
        fields += _scanner_fields(scanner, full=querytype == 'ipcontext')
    fields += _service_fields(service, restricted, full=querytype != 'ipquick')
    tone = _TONES.get(str(scanner.get('classification')).lower()) if querytype != 'riot' and scanner.get('found') is True else None
    if not tone and service.get('found') is True:
        tone = 'good'
    more = _activity(scanner) if querytype == 'ipcontext' and scanner.get('found') is True else []
    return _card(f"GreyNoise `{_plain(querytype)}` lookup for `{_plain(ip)}`:", fields, tone, more)


def _ping(answer):
    # The answer names the offering and the plan; it had an expiration date once.
    fields = [{'name': name, 'value': str(answer[key])} for key, name in
              (('offering', 'Offering'), ('plan', 'Plan'), ('expiration', 'Expiration')) if answer.get(key)]
    return _card('GreyNoise account:', fields or [{'name': 'Status', 'value': 'pong'}])


def _timeline(query, base, headers):
    filtertype = query[0].strip().lower().split(':')[0]
    filtervalues = query[0].strip().lower().split(':')[1:]
    filtertypes = {
        'daily': {'endpoint': 'daily-summary', 'filters': {'days': 1, 'cursor': None, 'limit': 50}},
        'hourly': {'endpoint': 'hourly-summary', 'filters': {'days': 1, 'cursor': None, 'limit': 50}},
        'field': {'endpoint': 'timeline', 'filters': {'days': 1, 'field': None, 'granularity': '1d'}},
    }
    if filtertype not in filtertypes or len(query) < 2:
        return {'messages': [{'text': 'GreyNoise `timeline`: give `daily`, `hourly` or `field`, then an IP address.'}]}
    ip = _address(query[1])
    if not ip:
        return {'messages': [{'text': 'GreyNoise `timeline`: give an IP address.'}]}
    queryfilter = filtertypes[filtertype]
    filterdict = {}
    if filtervalues:
        for filtervalue in ':'.join(filtervalues).split(','):
            name, _, value = filtervalue.partition(':')
            if name and value:
                filterdict[name] = value
    for field, default in queryfilter['filters'].items():
        if field not in filterdict and default:
            filterdict[field] = default
    endpoint = base + urllib.parse.quote(QUERYTYPES['timeline'] + ip) + '/' + queryfilter['endpoint']
    endpoint += '?' + urllib.parse.urlencode(filterdict) if filterdict else ''
    answer = _json(_get(endpoint, headers, 'timeline'), 'timeline')
    if answer.get('message') == 'Forbidden':
        return {'messages': [{'text': 'Your API key does not have access to the GreyNoise timeline functionality.'}]}
    # The original author could not finish this without a key that has the subscription.
    return {'messages': [{'text': 'GreyNoise timeline rendering is not yet implemented in this module.'}]}


@cmdutils.ai_accepts(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    keys = settings.APIURL['greynoise']['key']
    keys = [keys] if isinstance(keys, str) else list(keys or [])
    keys = [key for key in keys if key and not str(key).startswith('<')]
    if not keys:
        return {'messages': [{'text': 'GreyNoise is not configured. Set `key` in `settings.py` (a free account at https://viz.greynoise.io/ is enough).'}]}
    if not params:
        return {'messages': [{'text': 'GreyNoise: give an IP address, or one of `' + '`, `'.join(QUERYTYPES) + '`.'}]}
    querytype = params[0].lower()
    query = params[1:] if querytype in QUERYTYPES else list(params)
    if querytype not in QUERYTYPES:
        querytype = 'community'
    base = settings.APIURL['greynoise']['url']
    headers = {'accept': settings.CONTENTTYPE, 'key': random.choice(keys)}
    try:
        if querytype in ('gnql', 'gnqlstats'):
            # Listed in the help since the start; no code ever ran for them.
            return {'messages': [{'text': f"GreyNoise `{_plain(querytype)}` lookups are not implemented in this module."}]}
        if querytype == 'ping':
            answer = _json(_get(base + QUERYTYPES['ping'], headers, 'ping'), 'ping')
            return _ping(answer) if answer.get('message') == 'pong' else {'messages': [{'text': 'GreyNoise did not answer `ping` with `pong`.'}]}
        if querytype == 'timeline':
            return _timeline(query, base, headers)
        ip = _address(query[0]) if query else None
        if not ip:
            return {'messages': [{'text': f"GreyNoise `{_plain(querytype)}`: give an IP address."}]}
        response = _get(base + urllib.parse.quote(QUERYTYPES[querytype] + ip), headers, querytype)
        if querytype == 'community':
            return _community(ip, _json(response, querytype))
        if querytype == 'similarity':
            answer = _json(response, querytype)
            if answer.get('message') == 'Forbidden':
                return {'messages': [{'text': 'Your API key does not have access to the GreyNoise similarity functionality.'}]}
            # Same as timeline: never finished without a key that has the subscription.
            return {'messages': [{'text': 'GreyNoise similarity rendering is not yet implemented in this module.'}]}
        if response.status_code == 404:
            return {'messages': [{'text': f"GreyNoise has nothing on `{_plain(ip)}`."}]}
        return _v3(querytype, ip, _json(response, querytype))
    except _Refused as refusal:
        return {'messages': [{'text': str(refusal)}]}
    except Exception:
        log.exception("greynoise module error")
        return {'messages': [{'text': 'The GreyNoise lookup failed; see the bot log for details.'}]}
