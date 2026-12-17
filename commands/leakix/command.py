#!/usr/bin/env python3
"""What the reply shows.

A host or a domain as a field/value record (addresses, reverse names, network,
AS, country and tags from its events), its services and its leaks as tables,
the leaks the most severe first, at most `MAX_ROWS` services and `LEAKLIMIT`
leaks, `tone` danger for a critical or high leak and warning for a medium one;
a domain's subdomains as a table; credentials LeakIX found are never shown;
LeakIX's JSON as uploads.
"""

from commands import cmdutils
import datetime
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

# The LeakIX API as github.com/LeakIX/LeakIXClient-Python uses it: /host/<ip> and
# /domain/<domain> answer {"Services": [event], "Leaks": [event]}, /api/subdomains/<domain>
# a list of {subdomain, distinct_ips, last_seen}; an event is an l9event (github.com/LeakIX/l9format).
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
_STRIP_RE = re.compile('[`|\n\r\'"]')
_SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')
_NO_TIME = '0001-01-01'


class _Refused(Exception):
    """LeakIX answered, but not with what was asked for. The text is for the channel."""


def _refusal(name, response):
    """What to say when the API did not answer 200, or None when it did.

    The API's own message is passed on: it is what tells an operator what to do
    ("Your API key is incompatible with API v2. Please regenerate it ...").
    """
    status = response.status_code
    if status == 200:
        return None
    try:
        body = response.json()
    except Exception:
        body = None
    if isinstance(body, dict):
        body = body.get('message') or body.get('error')
    error = _plain(body if isinstance(body, str) else '', 200)
    said = f": `{error}`" if error else '.'
    if status in (401, 403):
        return f"{name} refused the API key (HTTP {status}){said}"
    if status == 429:
        return f"{name} is rate-limiting this key (HTTP 429){said}"
    return f"{name} did not answer the lookup (HTTP {status}){said}"


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _target(raw):
    """(the address or domain in what was typed, 'ip' or 'domain'), or (None, None)."""
    value = raw.strip().strip('`').replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    value = re.sub(r'^(?:https?|hxxps?)://', '', value, flags=re.IGNORECASE).split('/', 1)[0]
    # An address may come with its port: 192.0.2.10:443, [2001:db8::1]:443.
    for candidate in (value, value.rsplit(':', 1)[0], value.strip('[]'), value.rsplit(':', 1)[0].strip('[]')):
        if '%' in candidate:
            continue
        try:
            return str(ipaddress.ip_address(candidate)), 'ip'
        except ValueError:
            continue
    value = value.split(':', 1)[0].rstrip('.').lower()
    return (value, 'domain') if HOSTNAME_RE.match(value) else (None, None)


def _limit(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _get(path, key):
    """(the answer, the response), or (None, None) when LeakIX knows nothing (HTTP 204 or 404)."""
    headers = {'accept': settings.CONTENTTYPE, 'api-key': key}
    response = requests.get(settings.APIURL['leakix']['url'] + path, headers=headers, timeout=(10, 30), allow_redirects=False)
    if response.status_code in (204, 404):
        return None, None
    refusal = _refusal('LeakIX', response)
    if refusal:
        raise _Refused(refusal)
    try:
        return response.json(), response
    except ValueError:
        raise _Refused('LeakIX answered with something that is not JSON.')


def _upload(kind, response):
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'filename': 'leakix-%s-%s.json' % (kind, stamp), 'bytes': response.content}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _text(value, limit=None):
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return ''
    text = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())
    return text[:limit] + '…' if limit and len(text) > limit else text


def _events(values):
    """The events in a list; an older answer groups a leak's events as {"events": [...]}."""
    events = []
    for value in values if isinstance(values, list) else []:
        if isinstance(value, dict) and isinstance(value.get('events'), list):
            events += [event for event in value['events'] if isinstance(event, dict)]
        elif isinstance(value, dict):
            events.append(value)
    return events


def _typed_ip(name, value):
    try:
        return {'name': name, 'value': value, 'stixtype': 'ipv4-addr' if ipaddress.ip_address(value).version == 4 else 'ipv6-addr'}
    except ValueError:
        return {'name': name, 'value': value or '-'}


def _typed_host(name, value):
    """A host name, typed; LeakIX gives an address as the host of a service that has no name."""
    return {'name': name, 'value': value, 'stixtype': 'domain-name'} if HOSTNAME_RE.match(value) else _typed_ip(name, value)


def _seen(event):
    time = _text(event.get('time'))
    return '-' if not time or time.startswith(_NO_TIME) else time


def _port(event):
    port = _text(event.get('port'))
    return int(port) if port.isdigit() else 0


def _protocol(event):
    protocol, ssl = _text(event.get('protocol')).upper() or '-', _dict(event.get('ssl'))
    return '%s (%s)' % (protocol, _text(ssl.get('version'), 20) or 'TLS') if ssl.get('enabled') is True else protocol


def _summary(event):
    return _text(_dict(event.get('http')).get('title'), 60) or _text(event.get('summary'), 60) or '-'


def _software(event):
    software = _dict(_dict(event.get('service')).get('software'))
    return ' '.join(word for word in (_text(software.get('name'), 30), _text(software.get('version'), 20)) if word) or '-'


def _service(event):
    return {'fields': [
        _typed_host('Host', _text(event.get('host'))), _typed_ip('IP Address', _text(event.get('ip'))),
        {'name': 'Port', 'value': _text(event.get('port')) or '-'}, {'name': 'Protocol', 'value': _protocol(event)},
        {'name': 'Software', 'value': _software(event)}, {'name': 'Summary', 'value': _summary(event)},
        {'name': 'Seen', 'value': _seen(event)},
    ]}


def _severity(event):
    severity = _text(_dict(event.get('leak')).get('severity')).lower()
    return severity if severity in _SEVERITIES else ''


def _leak(event):
    return {'fields': [
        {'name': 'Severity', 'value': _severity(event).title() or '-'},
        {'name': 'Plugin', 'value': _text(event.get('event_source'), 40) or '-'},
        _typed_host('Host', _text(event.get('host'))), _typed_ip('IP Address', _text(event.get('ip'))),
        {'name': 'Port', 'value': _text(event.get('port')) or '-'},
        {'name': 'Type', 'value': _text(_dict(event.get('leak')).get('type'), 30) or '-'},
        {'name': 'Summary', 'value': _text(event.get('summary'), 60) or '-'},
        {'name': 'Seen', 'value': _seen(event)},
    ]}


def _record(target, kind, events):
    """The host or domain as one record, from what its events say."""
    fields = [_typed_ip('IP Address', target) if kind == 'ip' else _typed_host('Domain', target)]
    reverse, addresses, tags = [], [], []
    for event in events:
        for values, value in ((reverse, _text(event.get('reverse'))), (addresses, _text(event.get('ip')))):
            if value and value not in values:
                values.append(value)
        for tag in event.get('tags') if isinstance(event.get('tags'), list) else []:
            if _text(tag) and _text(tag) not in tags:
                tags.append(_text(tag))
    if kind == 'domain':
        fields += [_typed_ip('IP Address', address) for address in addresses[:10]]
    fields += [_typed_host('Reverse DNS', name) for name in reverse[:5]]
    network = next((_dict(event.get('network')) for event in events if _dict(event.get('network')).get('organization_name')), {})
    if _text(network.get('organization_name')):
        fields.append({'name': 'Organization', 'value': _text(network.get('organization_name'))})
    asn = network.get('asn')
    if isinstance(asn, int) and not isinstance(asn, bool) and asn > 0:
        fields.append({'name': 'ASN', 'value': 'AS%d' % (asn,)})
    if _text(network.get('network')):
        fields.append({'name': 'Network', 'value': _text(network.get('network'))})
    geoip = next((_dict(event.get('geoip')) for event in events if _dict(event.get('geoip')).get('country_iso_code')), {})
    if _text(geoip.get('country_iso_code')):
        fields.append(cmdutils.country_field(_text(geoip.get('country_iso_code')), _text(geoip.get('country_name')) or None))
    if tags:
        fields.append({'name': 'Tags', 'value': ', '.join(tags)})
    return fields


def _lookup(target, kind, key):
    """The sections for a host or a domain's services and leaks, and the upload; ([], None) when LeakIX knows nothing."""
    answer, response = _get('%s/%s' % ('host' if kind == 'ip' else 'domain', urllib.parse.quote(target, safe='')), key)
    if not isinstance(answer, dict):
        if answer is not None:
            log.warning("leakix: %s/ answered with a %s, not a host record", 'host' if kind == 'ip' else 'domain', type(answer).__name__)
        return [], None
    services, leaks = _events(answer.get('Services')), _events(answer.get('Leaks'))
    if not services and not leaks:
        return [], None
    quoted = _plain(target, 260)
    first = {'preamble': 'LeakIX knows %d service(s) and %d leak(s) for `%s`:' % (len(services), len(leaks), quoted),
             'render': 'kv', 'records': [{'fields': _record(target, kind, services + leaks)}]}
    severities = {_severity(event) for event in leaks}
    if severities & {'critical', 'high'}:
        first['tone'] = 'danger'
    elif 'medium' in severities:
        first['tone'] = 'warning'
    sections = [first]
    if services:
        services.sort(key=_port)
        shown = services[:_limit('MAX_ROWS', 10)]
        section = {'paragraph': 'Services (%d of %d)' % (len(shown), len(services)), 'render': 'table',
                   'records': [_service(event) for event in shown]}
        if len(services) > len(shown):
            section['raw_markdown'] = '_The JSON file has the rest._'
        sections.append(section)
    if leaks:
        seen, unique = set(), []
        for event in sorted(leaks, key=lambda event: (_SEVERITIES.index(_severity(event)) if _severity(event) else len(_SEVERITIES),
                                                      _port(event))):
            mark = (_text(event.get('event_source')), _text(event.get('host')), _text(event.get('ip')), _text(event.get('port')))
            if mark not in seen:
                seen.add(mark)
                unique.append(event)
        shown = unique[:_limit('LEAKLIMIT', 10)]
        section = {'paragraph': 'Leaks (%d of %d), the most severe first' % (len(shown), len(unique)), 'render': 'table',
                   'records': [_leak(event) for event in shown]}
        if len(unique) > len(shown):
            section['raw_markdown'] = '_The JSON file has the rest._'
        sections.append(section)
    return sections, _upload('host' if kind == 'ip' else 'domain', response)


def _subdomains(domain, key):
    answer, response = _get('api/subdomains/' + urllib.parse.quote(domain, safe=''), key)
    rows = [{'fields': [_typed_host('Subdomain', _text(item.get('subdomain'))),
                        {'name': 'Distinct IPs', 'value': _text(item.get('distinct_ips')) or '-'},
                        {'name': 'Last Seen', 'value': _text(item.get('last_seen')) or '-'}]}
            for item in answer if isinstance(item, dict)] if isinstance(answer, list) else []
    if not rows:
        return [], None
    shown = rows[:_limit('MAX_ROWS', 10)]
    section = {'paragraph': 'Subdomains (%d of %d)' % (len(shown), len(rows)), 'render': 'table', 'records': shown}
    if len(rows) > len(shown):
        section['raw_markdown'] = '_The JSON file has the rest._'
    return [section], _upload('subdomains', response)


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': 'LeakIX: give an IP address, a domain or a URL, as `@leakix <IP|domain|URL>`.'}]}
    target, kind = _target(params[0])
    if not target:
        return {'messages': [{'text': 'LeakIX: `%s` is not an IP address, a domain or a URL.' % (_plain(params[0]),)}]}
    keys = settings.APIURL['leakix']['key']
    keys = [keys] if isinstance(keys, str) else list(keys or [])
    keys = [key for key in keys if key and not str(key).startswith('<')]
    if not keys:
        return {'messages': [{'text': 'LeakIX is not configured. Set `key` in `settings.py` (https://leakix.net/).'}]}
    key = random.choice(keys)
    sections, uploads = [], []
    try:
        found, upload = _lookup(target, kind, key)
        sections += found
        uploads += [upload] if upload else []
        if kind == 'domain':
            try:
                found, upload = _subdomains(target, key)
            except _Refused as refused:
                if not sections:
                    raise
                found, upload = [{'preamble': 'The subdomains were not read. %s' % (refused,)}], None
            sections += found
            uploads += [upload] if upload else []
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("leakix module error")
        return {'messages': [{'text': 'The LeakIX lookup failed; see the bot log for details.'}]}
    if not sections:
        return {'messages': []}     # nothing known stays silent
    if sections[0].get('render') != 'kv':
        sections.insert(0, {'preamble': 'LeakIX knows no service or leak for `%s`:' % (_plain(target, 260),)})
    return {'source': 'LeakIX', 'responses': sections, 'uploads': uploads}
