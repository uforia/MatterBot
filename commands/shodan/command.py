#!/usr/bin/env python3
"""What the reply shows.

A host as a field/value record (names and domains each a typed field, ports,
tags, the CVE IDs of its banners) and its services as a table (TLS from
`ssl.versions`, a banner's `vulns` counted), `tone` danger for a `c2`,
`compromised` or `malware` tag and warning for a host with vulnerabilities; a
host-name search, `count` and `search` as tables with their facets, `search`
reading at most `MAX_PAGES` pages; Shodan's JSON as uploads.
"""

from commands import cmdutils
import datetime
import ipaddress
import logging
import math
import random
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

QUERYTYPES = ('ip', 'host', 'count', 'search', 'credits', 'account')
MAX_ROWS = 15     # services or matches in a table
MAX_NAMES = 10    # host names, and domains, in a host record
MAX_VULNS = 25    # CVE IDs in a host record
# A host name as Shodan's search takes it, checked after lower-casing.
_NAME_RE = re.compile(r'(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})')
# A facet as the module shows it in a heading: Shodan's facet names are words, dots and colons.
_FACET_RE = re.compile(r'[^\w.:-]')
# Tags Shodan gives a banner or a host that make the card red (https://datapedia.shodan.io).
_DANGER_TAGS = {'c2', 'compromised', 'malware'}


class _Refused(Exception):
    """Shodan answered, but not with what was asked for. The text is for the channel."""


def _cell(value):
    """Text the module writes into its own Markdown: no backtick or line break."""
    return ' '.join(str(value).replace('`', '').split())


def _keys():
    keys = settings.APIURL['shodan'].get('key')
    keys = [keys] if isinstance(keys, str) else list(keys or [])
    return [key for key in keys if isinstance(key, str) and key and not key.startswith('<')]


def _address(value):
    """The IPv4 address in what was typed (`8.8.8[.]8`, `8.8.8.8:8080`), or None."""
    value = value.strip('`').replace('[', '').replace(']', '')
    if value.count(':') == 1:
        value = value.split(':')[0]
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def _name(value):
    value = value.strip('`').replace('[', '').replace(']', '').lower().rstrip('.')
    return value if _NAME_RE.fullmatch(value) else None


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _typed(name, value, group=None):
    """A field for an address or a name, typed by its shape so the renderer defangs it."""
    field = {'name': name, 'value': value}
    text = str(value)
    try:
        field['stixtype'] = 'ipv4-addr' if ipaddress.ip_address(text).version == 4 else 'ipv6-addr'
    except ValueError:
        if _NAME_RE.fullmatch(text.lower()):
            field['stixtype'] = 'domain-name'
    if group:
        field['group'] = group
    return field


def _strings(values):
    return [str(value) for value in values or [] if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip()]


def _vulns(item):
    """The CVE IDs of a banner (an object keyed by CVE) or a host (a list of them)."""
    vulns = item.get('vulns')
    if isinstance(vulns, dict):
        return sorted(str(key) for key in vulns)
    return sorted(_strings(vulns)) if isinstance(vulns, list) else []


def _tls(banner):
    """The TLS versions a service accepts, or `-` for a service without TLS."""
    ssl = banner.get('ssl')
    if not isinstance(ssl, dict):
        return '-'
    # Shodan lists a version the service refuses with a `-` in front of it.
    versions = [version for version in _strings(ssl.get('versions')) if not version.startswith('-')]
    if versions:
        return ', '.join(versions)
    cipher = ssl.get('cipher') if isinstance(ssl.get('cipher'), dict) else {}
    return str(cipher.get('version') or 'yes')


def _banner_text(banner, limit=60):
    """The start of what the service said, printable and on one line."""
    text = ''.join(c if c.isprintable() else ' ' for c in str(banner.get('data') or ''))
    text = ' '.join(text.split())
    return (text[:limit] + '…' if len(text) > limit else text) or '-'


def _service(banner, with_ip=False):
    """One banner as a table row; a search's row starts with the host's address and first name."""
    shodan = banner.get('_shodan') if isinstance(banner.get('_shodan'), dict) else {}
    fields = []
    if with_ip:
        fields.append(_typed('IP Address', banner.get('ip_str') or '-'))
        # A field is defanged at its first dot only, so a row shows one name and how many more there are.
        hostnames = _strings(banner.get('hostnames'))
        if hostnames:
            more = f' (+{len(hostnames) - 1})' if len(hostnames) > 1 else ''
            fields.append({'name': 'Hostname', 'value': hostnames[0] + more, 'stixtype': 'domain-name'})
        else:
            fields.append({'name': 'Hostname', 'value': '-'})
    vulns = _vulns(banner)
    fields += [
        {'name': 'Port', 'value': str(banner.get('port', '-'))},
        {'name': 'Proto', 'value': str(banner.get('transport') or '-')},
        {'name': 'Service', 'value': str(shodan.get('module') or '-')},
        {'name': 'Product', 'value': ' '.join(_strings([banner.get('product'), banner.get('version')])) or '-'},
        {'name': 'TLS', 'value': _tls(banner)},
        {'name': 'Vulns', 'value': str(len(vulns)) if vulns else '-'},
        {'name': 'Banner', 'value': _banner_text(banner)},
    ]
    return {'fields': fields}


def _tone(tags, vulns):
    if _DANGER_TAGS & {tag.lower() for tag in tags}:
        return 'danger'
    return 'warning' if vulns else None


def _upload(querytype, response, part=''):
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'filename': f'shodan-{querytype}{part}-{stamp}.json', 'bytes': response.content}


def _get(path, what, params=None):
    """(Shodan's answer, the response), or (None, response) when Shodan has nothing on it."""
    query = dict(params or {})
    query['key'] = random.choice(_keys())
    response = requests.get(settings.APIURL['shodan']['url'].rstrip('/') + path, params=query,
                            headers={'Accept': settings.CONTENTTYPE}, timeout=(10, 30))
    status = response.status_code
    try:
        answer = response.json()
    except ValueError:
        raise _Refused(f"Shodan answered {what} with something that is not JSON (HTTP {status}).")
    error = answer.get('error') if isinstance(answer, dict) else None
    if isinstance(error, str):
        if 'No information available' in error:
            return None, response
        raise _Refused(f"Shodan refused {what} (HTTP {status}): `{_cell(error)[:200]}`")
    if status != 200 or not isinstance(answer, dict):
        raise _Refused(f"Shodan did not answer {what} (HTTP {status}).")
    return answer, response


def _host_record(answer):
    """The host's general information as one field/value record, and the card's tone."""
    fields = [_typed('IP Address', answer.get('ip_str') or '-')]
    for key, name in (('hostnames', 'Hostname'), ('domains', 'Domain')):
        fields += [_typed(name, value) for value in _strings(answer.get(key))[:MAX_NAMES]]
    for key, name in (('org', 'Organisation'), ('isp', 'ISP'), ('asn', 'ASN'), ('os', 'OS')):
        if answer.get(key):
            fields.append({'name': name, 'value': str(answer[key])})
    if answer.get('country_code') or answer.get('country_name'):
        fields.append(cmdutils.country_field(answer.get('country_code') or '', answer.get('country_name')))
    if answer.get('city'):
        fields.append({'name': 'City', 'value': str(answer['city'])})
    ports = sorted({port for port in answer.get('ports') or [] if _number(port) is not None})
    if ports:
        fields.append({'name': 'Ports', 'value': ', '.join(str(port) for port in ports)})
    banners = [banner for banner in answer.get('data') or [] if isinstance(banner, dict)]
    tags = sorted(set(_strings(answer.get('tags'))) | {tag for banner in banners for tag in _strings(banner.get('tags'))})
    if tags:
        fields.append({'name': 'Tags', 'value': ', '.join(tags)})
    vulns = sorted(set(_vulns(answer)) | {cve for banner in banners for cve in _vulns(banner)})
    if vulns:
        more = f' …(+{len(vulns) - MAX_VULNS} more)' if len(vulns) > MAX_VULNS else ''
        fields.append({'name': 'Vulnerabilities', 'value': ', '.join(vulns[:MAX_VULNS]) + more})
    if answer.get('last_update'):
        fields.append({'name': 'Last Update', 'value': str(answer['last_update'])})
    return {'fields': fields}, _tone(tags, vulns), banners


def _lookup_ip(ip):
    answer, response = _get(f'/shodan/host/{ip}', 'the host lookup')
    if answer is None:
        return {'messages': []}
    record, tone, banners = _host_record(answer)
    first = {'preamble': f"Shodan host record for `{_cell(ip)}`:", 'render': 'kv', 'records': [record]}
    if tone:
        first['tone'] = tone
    responses = [first]
    if banners:
        banners.sort(key=lambda banner: (_number(banner.get('port')) or 0, str(banner.get('transport'))))
        shown = banners[:MAX_ROWS]
        services = {'paragraph': f"Services ({len(shown)} of {len(banners)})", 'render': 'table',
                    'records': [_service(banner) for banner in shown]}
        if len(banners) > len(shown):
            services['raw_markdown'] = '_The JSON file has the rest._'
        responses.append(services)
    return {'source': 'Shodan', 'responses': responses, 'uploads': [_upload('ip', response)]}


def _lookup_name(name):
    # A free-text search: no filter, so it costs no query credit.
    answer, response = _get('/shodan/host/search', 'the search', {'query': name})
    matches = [match for match in (answer or {}).get('matches') or [] if isinstance(match, dict)]
    if not matches:
        return {'messages': []}
    total = _number(answer.get('total')) or len(matches)
    shown = matches[:MAX_ROWS]
    preamble = f"Shodan finds {total} banner(s) that mention `{_cell(name)}`"
    preamble += f", the first {len(shown)}:" if total > len(shown) else ':'
    section = {'preamble': preamble, 'render': 'table', 'records': [_service(match, with_ip=True) for match in shown]}
    if total > len(shown):
        section['raw_markdown'] = '_The JSON file has the first page of results._'
    tags = {tag for match in shown for tag in _strings(match.get('tags'))}
    tone = _tone(tags, [cve for match in shown for cve in _vulns(match)])
    if tone:
        section['tone'] = tone
    return {'source': 'Shodan', 'responses': [section], 'uploads': [_upload('host', response)]}


def _search_terms(params):
    """(query, filters, facets, limit) from `query:a,b filters:x:y facets:z limit:n`, in the order typed."""
    terms = {'query': [], 'filters': [], 'facets': []}
    limit = None
    for param in params:
        kind, _, values = param.partition(':')
        if kind in terms:
            for value in values.split(','):
                value = value.replace('[', '').replace(']', '').replace('hxxp', 'http') if kind == 'query' else value
                if value and value not in terms[kind]:
                    terms[kind].append(value)
        elif kind == 'limit':
            limit = values
    return terms['query'], terms['filters'], terms['facets'], limit


def _asked(query, filters, facets):
    text = f"`{_cell(' '.join(query))}`"
    if filters:
        text += f", filters `{_cell(' '.join(filters))}`"
    if facets:
        text += f", facets `{_cell(','.join(facets))}`"
    return text


def _facet_sections(answer):
    sections = []
    facets = answer.get('facets') if isinstance(answer.get('facets'), dict) else {}
    for facet, entries in facets.items():
        rows = [entry for entry in entries or [] if isinstance(entry, dict)]
        if rows:
            sections.append({'paragraph': f"Grouped by {_FACET_RE.sub('', str(facet))[:40]}", 'render': 'table',
                             'records': [{'fields': [_typed('Value', entry.get('value', '-')),
                                                     {'name': 'Count', 'value': str(entry.get('count', '-'))}]}
                                         for entry in rows]})
    return sections


def _count(params):
    query, filters, facets, _ = _search_terms(params)
    if not query:
        return {'messages': [{'text': 'Shodan `count`: say what to count, as `query:<word1,word2,...>`.'}]}
    asked = {'query': ' '.join(query + filters)}
    if facets:
        asked['facets'] = ','.join(facets)
    answer, response = _get('/shodan/host/count', 'the count', asked)
    total = _number((answer or {}).get('total'))
    sections = [{'preamble': f"Shodan count for {_asked(query, filters, facets)}: "
                             f"{total if total is not None else 'no'} result(s)."}]
    sections += _facet_sections(answer or {})
    return {'source': 'Shodan', 'responses': sections, 'uploads': [_upload('count', response)]}


def _search(params):
    query, filters, facets, limit = _search_terms(params)
    if not query:
        return {'messages': [{'text': 'Shodan `search`: say what to search for, as `query:<word1,word2,...>`.'}]}
    try:
        wanted = int(limit) if limit is not None else 100
    except ValueError:
        wanted = 0
    if wanted < 1:
        return {'messages': [{'text': 'Shodan `search`: the limit must be a whole number from 1.'}]}
    # Every 100 results past the first page cost a query credit.
    pages = min(math.ceil(wanted / 100), max(1, int(settings.MAX_PAGES)))
    asked = {'query': ' '.join(query + filters)}
    if facets:
        asked['facets'] = ','.join(facets)
    first, uploads, notes = None, [], []
    for page in range(1, pages + 1):
        if page > 1:
            asked['page'] = page
        try:
            answer, response = _get('/shodan/host/search', f'page {page} of the search', asked)
        except _Refused as refused:
            if first is None:
                raise
            notes.append(f"_Page {page} was not read: {refused}_")
            break
        uploads.append(_upload('search', response, f'-page-{page}'))
        matches = (answer or {}).get('matches') if isinstance((answer or {}).get('matches'), list) else []
        if first is None:
            first = answer or {}
        if len(matches) < 100:
            break
    total = _number(first.get('total'))
    matches = [match for match in first.get('matches') or [] if isinstance(match, dict)]
    preamble = f"Shodan search for {_asked(query, filters, facets)}: {total if total is not None else 'no'} result(s)"
    if not matches:
        return {'source': 'Shodan', 'responses': [{'preamble': preamble + '.'}] + _facet_sections(first),
                'uploads': uploads}
    shown = matches[:MAX_ROWS]
    sections = [{'preamble': preamble + f", the first {len(shown)}:" if (total or 0) > len(shown) else preamble + ':',
                 'render': 'table', 'records': [_service(match, with_ip=True) for match in shown]}]
    if math.ceil(wanted / 100) > pages:
        notes.append(f"_Read {pages} page(s) of 100, the most `MAX_PAGES` allows; each page past the first costs a query credit._")
    notes.append('_The JSON file holds the page read._' if len(uploads) == 1
                 else f"_The JSON files hold the {len(uploads)} pages read._")
    sections[0]['raw_markdown'] = '\n'.join(notes)
    return {'source': 'Shodan', 'responses': sections + _facet_sections(first), 'uploads': uploads}


def _credits():
    answer, _ = _get('/api-info', 'the account lookup')
    answer = answer or {}
    limits = answer.get('usage_limits') if isinstance(answer.get('usage_limits'), dict) else {}
    fields = [{'name': 'Plan', 'value': str(answer.get('plan') or '-')}]
    for key, name in (('query_credits', 'Query Credits'), ('scan_credits', 'Scan Credits'), ('monitored_ips', 'Monitored IPs')):
        if key in answer:
            fields.append({'name': name, 'value': f"{answer[key]} of {limits.get(key, '?')}"})
    if 'unlocked_left' in answer:
        fields.append({'name': 'Unlocks Left', 'value': str(answer['unlocked_left'])})
    for key, name in (('https', 'HTTPS'), ('telnet', 'Telnet')):
        if isinstance(answer.get(key), bool):
            fields.append({'name': name, 'value': 'yes' if answer[key] else 'no'})
    return {'source': 'Shodan', 'responses': [{'preamble': 'Shodan account:', 'render': 'kv', 'records': [{'fields': fields}]}]}


def _usage():
    return {'messages': [{'text': 'Shodan: give an IPv4 address, a host name, or one of `' + '`, `'.join(QUERYTYPES) + '`.'}]}


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.DOMAIN)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _usage()
    querytype = params[0].lower()
    if querytype not in QUERYTYPES:
        if _address(params[0]):
            querytype, params = 'ip', params[:1]
        elif _name(params[0]):
            querytype, params = 'host', params[:1]
        else:
            return _usage()
    else:
        params = params[1:]
    if not _keys():
        return {'messages': [{'text': 'Shodan is not configured. Set `key` in `settings.py`.'}]}
    try:
        if querytype == 'ip':
            ip = _address(params[0]) if params else None
            if not ip:
                return {'messages': [{'text': 'Shodan `ip`: give an IPv4 address.'}]}
            return _lookup_ip(ip)
        if querytype == 'host':
            name = _name(params[0]) if params else None
            if not name:
                return {'messages': [{'text': 'Shodan `host`: give a host name.'}]}
            return _lookup_name(name)
        if querytype == 'count':
            return _count(params)
        if querytype == 'search':
            return _search(params)
        return _credits()
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("shodan module error")
        return {'messages': [{'text': 'The Shodan lookup failed; see the bot log for details.'}]}
