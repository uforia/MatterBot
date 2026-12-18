#!/usr/bin/env python3
"""What the reply shows.

APIVoid's v2 API: a POST with the key in an `X-API-Key` header; a v1 address in
`settings.py` is replaced. `iprep`, `domainrep` and `urlrep` as a field/value
record (risk score, detections, location, AS, and the anonymity, category and
security flags that are true), `tone` warning when an engine lists the target;
the engines that list it as a table, at most `MAX_DETECTIONS`; `dnslookup` as a
table of records (`DNS_TYPES`), at most `MAX_RECORDS`; the credits left from
`X-Service-Quota`; APIVoid's JSON as an upload.
"""

from commands import cmdutils
import datetime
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


# APIVoid's v2 API, as documented at https://docs.apivoid.com/: a POST of a JSON
# body to https://api.apivoid.com/v2/<service>, the key in an X-API-Key header.
# The v1 API (endpoint.apivoid.com, the key in the query string) "may be
# permanently removed at any time from November 1, 2026"
# (https://docs.apivoid.com/migrate-to-v2/).
V2_URL = 'https://api.apivoid.com/v2/'
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)
URL_RE = re.compile(r'^(?:https?|hxxps?)://[^\s\x00-\x1f]{4,2048}$', re.IGNORECASE)
_STRIP_RE = re.compile('[`|\n\r\'"]')


class _Refused(Exception):
    """APIVoid answered, but not with what was asked for. The text is for the channel."""


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _validate_ip(raw):
    q = raw.strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    q = re.sub(r'^(?:https?|hxxps?)://', '', q).split('/', 1)[0]
    if '%' in q:
        # An IPv6 zone names an interface on one machine, and ipaddress keeps any text after
        # the % (a backtick, a mention): refused, as cmdutils.classify() refuses it.
        return None
    try:
        return str(ipaddress.ip_address(q))
    except ValueError:
        return None


def _validate_domain(raw):
    q = raw.strip().lower().replace('[.]', '.').replace('(.)', '.')
    q = re.sub(r'^(?:https?|hxxps?)://', '', q).split('/', 1)[0]
    return q if HOSTNAME_RE.match(q) else None


def _validate_url(raw):
    q = raw.strip().replace('[.]', '.').replace('(.)', '.').replace('[:]', ':')
    q = re.sub(r'^hxxps?://', lambda m: m.group(0).replace('hxxp', 'http'), q, flags=re.IGNORECASE)
    return q if URL_RE.match(q) else None


# Each subcommand: its v2 service, the body field the value goes in, its check and what it is called.
SUBCOMMANDS = {
    'iprep':     {'service': 'ip-reputation',     'param': 'ip',   'validator': _validate_ip,     'label': 'IP reputation'},
    'domainrep': {'service': 'domain-reputation', 'param': 'host', 'validator': _validate_domain, 'label': 'domain reputation'},
    'urlrep':    {'service': 'url-reputation',    'param': 'url',  'validator': _validate_url,    'label': 'URL reputation'},
    'dnslookup': {'service': 'dns-lookup',        'param': 'host', 'validator': _validate_domain, 'label': 'DNS lookup'},
}

# A bare indicator, with no subcommand, gets its reputation looked up. Never
# `dnslookup`: a domain has one obvious default, and it is `domainrep`.
BARE_INDICATOR_SUBCOMMANDS = {
    cmdutils.IP: 'iprep',
    cmdutils.IPV6: 'iprep',
    cmdutils.DOMAIN: 'domainrep',
    cmdutils.URL: 'urlrep',
}

# Flags that are worth saying when they are true, by where APIVoid puts them.
_ANONYMITY = (('is_proxy', 'open proxy'), ('is_webproxy', 'web proxy'), ('is_residential_proxy', 'residential proxy'),
              ('is_vpn', 'VPN'), ('is_tor', 'Tor'), ('is_relay', 'relay'), ('is_hosting', 'hosting'))
_IP_NOTES = (('is_bogon', 'bogon'), ('is_spamhaus_drop', 'Spamhaus DROP'), ('is_fake_bot', 'fake search engine bot'),
             ('is_search_engine_bot', 'verified search engine bot'), ('is_public_dns', 'public DNS resolver'),
             ('is_satellite', 'satellite'), ('is_major_provider_spf_ip', 'major mail provider SPF range'))
_CATEGORIES = (('is_free_hosting', 'free hosting'), ('is_anonymizer', 'anonymizer'), ('is_url_shortener', 'URL shortener'),
               ('is_free_dynamic_dns', 'free dynamic DNS'), ('is_code_sandbox', 'code sandbox'),
               ('is_form_builder', 'form builder'), ('is_free_file_sharing', 'free file sharing'), ('is_pastebin', 'pastebin'),
               ('is_qrcode_service', 'QR code service'))
# security_checks that are true for an ordinary site, or only repeat a field shown on its own.
_ORDINARY = {'is_url_accessible', 'is_valid_https', 'is_domain_ipv4_assigned', 'is_domain_ipv4_valid',
             'is_domain_blacklisted', 'is_http_status_error', 'is_http_client_error', 'is_http_server_error'}


def _text(value, limit=None):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ''
    text = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(value)).split())
    return text[:limit] + '…' if limit and len(text) > limit else text


def _dict(value):
    return value if isinstance(value, dict) else {}


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _typed(name, value, stixtype):
    return {'name': name, 'value': value, 'stixtype': stixtype}


def _ip_field(name, value):
    try:
        return _typed(name, value, 'ipv4-addr' if ipaddress.ip_address(value).version == 4 else 'ipv6-addr')
    except ValueError:
        return {'name': name, 'value': value}


def _host_field(name, value):
    return _typed(name, value, 'domain-name') if HOSTNAME_RE.match(value) else {'name': name, 'value': value}


def _true(flags, names):
    return [label for key, label in names if flags.get(key) is True]


def _score(answer):
    return _number(_dict(answer.get('risk_score')).get('result'))


def _detections(blacklists):
    found, engines = _number(blacklists.get('detections')), _number(blacklists.get('engines_count'))
    if found is None or engines is None:
        return None
    rate = _text(blacklists.get('detection_rate'), 10)
    return '%d of %d engines%s' % (found, engines, ' (%s)' % (rate,) if rate else '')


def _location(details):
    """Country, place, ISP and AS of the address an answer describes."""
    fields = []
    code, country = _text(details.get('country_code')), _text(details.get('country_name'))
    if len(code) == 2 and code.isalpha():
        fields.append(cmdutils.country_field(code, country or None))
    elif country:
        fields.append({'name': 'Country', 'value': country})
    place = ', '.join(p for p in (_text(details.get('city_name')), _text(details.get('region_name'))) if p)
    if place:
        fields.append({'name': 'Place', 'value': place})
    if _text(details.get('isp')):
        fields.append({'name': 'ISP', 'value': _text(details.get('isp'))})
    return fields


def _lead(target_field, answer, blacklists):
    fields = [target_field]
    score = _score(answer)
    if score is not None:
        fields.append({'name': 'Risk Score', 'value': '%d / 100' % (score,)})
    if _detections(blacklists):
        fields.append({'name': 'Detections', 'value': _detections(blacklists)})
    return fields


def _ip_fields(target, answer):
    info, asn = _dict(answer.get('information')), _dict(answer.get('asn'))
    fields = _lead(_ip_field('IP Address', target), answer, _dict(answer.get('blacklists')))
    if _text(info.get('reverse_dns')):
        fields.append(_host_field('Reverse DNS', _text(info.get('reverse_dns'))))
    fields += _location(info)
    number = _text(asn.get('asn')) or _text(info.get('asn'))
    if number:
        fields.append({'name': 'AS', 'value': ' '.join(p for p in (number, _text(asn.get('asname'))) if p)})
    for name, key in (('Network', 'route'), ('AS Type', 'type')):
        if _text(asn.get(key)):
            fields.append({'name': name, 'value': _text(asn.get(key))})
    anonymity = _true(_dict(answer.get('anonymity')), _ANONYMITY)
    if anonymity:
        fields.append({'name': 'Anonymity', 'value': ', '.join(anonymity)})
    notes = _true(info, _IP_NOTES) + ['%s %s' % (label, _text(info.get(key), 40)) for key, label in
                                       (('cloud_provider', 'cloud:'), ('edge_service', 'edge:'), ('related_service_name', 'service:'))
                                       if _text(info.get(key))]
    if notes:
        fields.append({'name': 'Notes', 'value': ', '.join(notes)})
    return fields


def _checks(checks):
    """The security checks that are true and say something about the target."""
    return [_text(key[3:].replace('_', ' '), 60) for key, value in checks.items()
            if isinstance(key, str) and key.startswith('is_') and key not in _ORDINARY and value is True]


def _age(checks):
    created, days = _text(checks.get('domain_creation_date')), _number(checks.get('domain_age_in_days'))
    if not created:
        return None
    return {'name': 'Registered', 'value': created + (' (%d days ago)' % (days,) if days else '')}


def _domain_fields(target, answer):
    details, checks = _dict(answer.get('server_details')), _dict(answer.get('security_checks'))
    fields = _lead(_host_field('Domain', target), answer, _dict(answer.get('blacklists')))
    if _text(details.get('ip')):
        fields.append(_ip_field('IP Address', _text(details.get('ip'))))
    if _text(details.get('reverse_dns')):
        fields.append(_host_field('Reverse DNS', _text(details.get('reverse_dns'))))
    fields += _location(details)
    if _text(details.get('asn')):
        fields.append({'name': 'AS', 'value': _text(details.get('asn'))})
    category = _true(_dict(answer.get('category')), _CATEGORIES)
    if category:
        fields.append({'name': 'Category', 'value': ', '.join(category)})
    flagged = [check for check in _checks(checks) if check not in ('domain recent', 'domain very recent')]
    if flagged:
        fields.append({'name': 'Checks', 'value': ', '.join(flagged)})
    if _text(checks.get('website_popularity')):
        fields.append({'name': 'Popularity', 'value': _text(checks.get('website_popularity'), 20)})
    if _age(checks):
        fields.append(_age(checks))
    return fields


def _url_fields(target, answer):
    details, checks = _dict(answer.get('server_details')), _dict(answer.get('security_checks'))
    fields = _lead(_typed('URL', target, 'url'), answer, _dict(answer.get('domain_blacklist')))
    status = _number(checks.get('http_status_code'))
    if status:
        fields.append({'name': 'HTTP Status', 'value': str(status)})
    title = _text(_dict(answer.get('html_info')).get('title'), 120)
    if title:
        fields.append({'name': 'Title', 'value': title})
    redirection = _dict(answer.get('redirection'))
    destination = _text(redirection.get('url'))
    if redirection.get('found') is True and URL_RE.match(destination):
        fields.append(_typed('Redirects To', destination, 'url'))
    kind = _dict(answer.get('file_type'))
    kind = _text(kind.get('signature'), 30) or _text(kind.get('extension'), 30)
    if kind:
        fields.append({'name': 'File Type', 'value': kind})
    if _text(details.get('ip')):
        fields.append(_ip_field('IP Address', _text(details.get('ip'))))
    if _text(details.get('hostname')):
        fields.append(_host_field('Reverse DNS', _text(details.get('hostname'))))
    fields += _location(details)
    if _text(details.get('asn')):
        fields.append({'name': 'AS', 'value': _text(details.get('asn'))})
    category = _true(_dict(answer.get('site_category')), _CATEGORIES)
    if category:
        fields.append({'name': 'Category', 'value': ', '.join(category)})
    flagged = [check for check in _checks(checks) if check not in ('domain recent', 'domain very recent')]
    if flagged:
        fields.append({'name': 'Checks', 'value': ', '.join(flagged)})
    if _age(checks):
        fields.append(_age(checks))
    return fields


def _engines(blacklists, most):
    """The engines that list the target, as a table, or None."""
    engines = blacklists.get('engines')
    engines = list(engines.values()) if isinstance(engines, dict) else engines if isinstance(engines, list) else []
    listed = [engine for engine in engines if isinstance(engine, dict) and engine.get('detected') is True]
    if not listed:
        return None
    rows, confidence = [], any(_text(engine.get('confidence')) for engine in listed[:most])
    for engine in listed[:most]:
        reference = _text(engine.get('reference'))
        fields = [{'name': 'Engine', 'value': _text(engine.get('name'), 60) or '-'}]
        if confidence:     # domains and URLs only
            fields.append({'name': 'Confidence', 'value': _text(engine.get('confidence'), 10) or '-'})
        fields.append(_typed('Reference', reference, 'url') if URL_RE.match(reference) else {'name': 'Reference', 'value': reference or '-'})
        rows.append({'fields': fields})
    section = {'paragraph': 'Listed by (%d of %d)' % (len(rows), len(listed)), 'render': 'table', 'records': rows}
    if len(listed) > len(rows):
        section['raw_markdown'] = '_The JSON file has the rest._'
    return section


def _record_value(kind, record):
    """A DNS record as one value: its target, with what else the record type carries."""
    target = _text(record.get('target'), 300)
    if kind == 'mx':
        return '%s %s' % (_text(record.get('pref')), target)
    if kind == 'soa':
        return ' '.join(p for p in (_text(record.get('mname')), _text(record.get('rname')), _text(record.get('serial'))) if p)
    if kind == 'caa':
        return ' '.join(p for p in (_text(record.get('flag')), _text(record.get('tag')), _text(record.get('value'), 200)) if p)
    if kind == 'srv':
        return ' '.join(p for p in (_text(record.get('priority')), _text(record.get('weight')), _text(record.get('port')), target) if p)
    if kind == 'https':
        return ' '.join(p for p in (_text(record.get('priority')), target, _text(record.get('params'), 100)) if p)
    return target


def _dns_rows(answer):
    rows = []
    records = _dict(answer.get('records'))
    for kind in records:
        for record in records[kind] if isinstance(records[kind], list) else []:
            if not isinstance(record, dict):
                continue
            value = _record_value(kind, record).strip()
            if kind in ('a', 'aaaa'):
                field = _ip_field('Value', value)
            elif kind in ('ns', 'cname') and HOSTNAME_RE.match(value.rstrip('.')):
                field = _host_field('Value', value.rstrip('.'))
            else:
                field = {'name': 'Value', 'value': value or '-'}
            rows.append({'fields': [{'name': 'Type', 'value': _text(kind, 10).upper() or '-'}, field,
                                    {'name': 'TTL', 'value': _text(record.get('ttl')) or '-'}]})
    return rows


def _limit(name, default):
    try:
        return max(1, int(getattr(settings, name, default)))
    except (TypeError, ValueError):
        return default


def _base(api):
    """The v2 address. A settings.py copied from the v1 defaults still names endpoint.apivoid.com."""
    base = (api.get('url') or V2_URL).rstrip('/') + '/'
    if urllib.parse.urlsplit(base).hostname == 'endpoint.apivoid.com':
        log.warning("apivoid: %s is APIVoid's v1 address; asking %s", base, V2_URL)
        return V2_URL
    return base


def _quota(response):
    """What the call cost and the credits left, from the X-Service-Quota header
    (call-usage=5; available=49942; ...), or None."""
    headers = getattr(response, 'headers', None) or {}
    quota = {}
    for pair in str(headers.get('X-Service-Quota') or '').split(';'):
        key, _, value = pair.strip().partition('=')
        if key in ('call-usage', 'available') and value.strip().isdigit():
            quota[key] = int(value.strip())
    if 'available' not in quota:
        return None
    used = quota.get('call-usage')
    return 'APIVoid credits: %s%d left.' % ('%d used, ' % (used,) if used is not None else '', quota['available'])


def _ask(sub, target, key):
    config = SUBCOMMANDS[sub]
    body = {config['param']: target}
    if sub == 'dnslookup':
        body['dns_types'] = re.sub(r'[^A-Za-z,-]', '', str(getattr(settings, 'DNS_TYPES', '') or '')) or 'A,AAAA,MX,NS,TXT'
    if sub == 'domainrep' and getattr(settings, 'INCLUDE_DOMAIN_AGE', False) is True:
        body['include_domain_age'] = True
    headers = {'Accept': 'application/json', 'Content-Type': 'application/json', 'X-API-Key': key,
               'User-Agent': 'MatterBot APIVoid module'}
    # No redirects: `requests` would send the X-API-Key header on to another host.
    response = requests.post(_base(getattr(settings, 'APIURL', {}).get('apivoid', {})) + config['service'], json=body,
                             headers=headers, allow_redirects=False, timeout=(10, 75 if sub == 'urlrep' else 30))
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if response.status_code != 200:
        raw = answer.get('error') if isinstance(answer, dict) else ''
        error = _plain(raw.strip().rstrip('.') if isinstance(raw, str) else '', 200)
        said = ': `%s`' % (error,) if error else ''
        if response.status_code in (401, 403):
            raise _Refused('APIVoid refused the key%s. A v1 key does not work with v2: '
                           'see https://docs.apivoid.com/migrate-to-v2/.' % (said,))
        if response.status_code == 402:
            raise _Refused('APIVoid says the credits are used up%s.' % (said,))
        if response.status_code == 429:
            raise _Refused('APIVoid says the rate limit is reached%s.' % (said,))
        raise _Refused('APIVoid answered with HTTP %s%s.' % (response.status_code, said))
    if not isinstance(answer, dict):
        raise _Refused('APIVoid answered with something that is not a JSON object.')
    return answer, response


def _usage():
    return 'Usage: `@apivoid <subcommand> <target>`, or a bare address, domain or URL. Subcommands: %s.' % (
        ', '.join('`%s`' % (sub,) for sub in SUBCOMMANDS),)


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': _usage()}]}
    sub = params[0].lower()
    if sub not in SUBCOMMANDS and len(params) == 1:
        # A bare indicator, with no subcommand: what the AI analyst sends, and a shortcut for people.
        bare = BARE_INDICATOR_SUBCOMMANDS.get(cmdutils.classify(params[0])[1])
        if bare:
            sub, params = bare, [bare, params[0]]
    if sub not in SUBCOMMANDS:
        return {'messages': [{'text': 'APIVoid: unknown subcommand `%s`. %s' % (_plain(params[0], 30), _usage())}]}
    config = SUBCOMMANDS[sub]
    if len(params) < 2:
        named = _plain(sub, 20)
        return {'messages': [{'text': 'Usage: `@apivoid %s <target>` (%s).' % (named, config['label'])}]}
    target = config['validator'](params[1])
    if not target:
        return {'messages': [{'text': 'APIVoid: `%s` is not a valid target for the %s.' % (_plain(params[1]), config['label'])}]}
    key = getattr(settings, 'APIURL', {}).get('apivoid', {}).get('key') or ''
    if not key or str(key).startswith('<'):
        return {'messages': [{'text': 'APIVoid is not configured. Set `key` in `settings.py` (https://www.apivoid.com/).'}]}
    try:
        answer, response = _ask(sub, target, key)
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("apivoid request failed")
        return {'messages': [{'text': 'The APIVoid lookup failed; see the bot log for details.'}]}
    quoted = _plain(target, 300)
    most = _limit('MAX_DETECTIONS', 10)
    if sub == 'dnslookup':
        rows = _dns_rows(answer)
        if not rows:
            return {'messages': [{'text': 'APIVoid has no DNS records for `%s`.' % (quoted,)}]}
        shown = rows[:_limit('MAX_RECORDS', 25)]
        section = {'preamble': 'APIVoid DNS lookup for `%s`:' % (quoted,), 'render': 'table', 'records': shown,
                   'paragraph': 'Records (%d of %d)' % (len(shown), len(rows))}
        if len(rows) > len(shown):
            section['raw_markdown'] = '_The JSON file has the rest._'
        sections = [section]
    else:
        build, blacklists = {'iprep': (_ip_fields, 'blacklists'), 'domainrep': (_domain_fields, 'blacklists'),
                             'urlrep': (_url_fields, 'domain_blacklist')}[sub]
        fields = build(target, answer)
        first = {'preamble': 'APIVoid %s for `%s`:' % (config['label'], quoted), 'render': 'kv', 'records': [{'fields': fields}]}
        listed = _number(_dict(answer.get(blacklists)).get('detections'))
        if listed:
            first['tone'] = 'warning'
        sections = [first]
        engines = _engines(_dict(answer.get(blacklists)), most)
        if engines:
            sections.append(engines)
    credits = _quota(response)
    if credits:
        sections.append({'preamble': credits})
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'source': 'APIVoid', 'responses': sections,
            'uploads': [{'filename': 'apivoid-%s-%s.json' % (sub, stamp), 'bytes': response.content}]}
