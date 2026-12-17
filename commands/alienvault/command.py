#!/usr/bin/env python3
"""What the reply shows.

Several endpoints merged into one record, in a fixed order, without repeated
rows; a count of the endpoints that did not answer.
"""

import concurrent.futures
import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging
from commands import cmdutils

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

_IPV4_RE = re.compile(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-65535]*)?$")
_IPV6_RE = re.compile(r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))")
_HOSTNAME_RE = re.compile(r"^(((?!\-))(xn\-\-)?[a-z0-9\-_]{0,61}[a-z0-9]{1,1}\.)*(xn\-\-)?([a-z0-9\-]{1,61}|[a-z0-9\-]{1,30})\.[a-z]{2,}$")
_STRIP_RE = re.compile('[`\\[\\]\n\r\'\"]')

_GEO_FIELDS = (('asn', 'ASN'), ('city', 'City'), ('region', 'Region'), ('country_name', 'Country'))
_EXIFTOOL_FIELDS = (('Original_Filename', 'Filename'), ('File_Description', 'Description'), ('MIME_Type', 'MIME-type'))
_INFO_FIELDS = (('file_type', 'File type'), ('filesize', 'Filesize'), ('md5', 'MD5 hash'), ('sha1', 'SHA1 hash'),
                ('sha256', 'SHA256 hash'), ('ssdeep', 'SSDEEP hash'))
_ANSWER_KEYS = {'reputation', 'data', 'url_list', 'passive_dns', 'analysis'} | {key for key, _ in _GEO_FIELDS}


def _text(text):
    return {'messages': [{'text': text}]}


def _querytype(query):
    if _IPV4_RE.search(query):
        return 'IPv4'
    if _IPV6_RE.search(query):
        return 'IPv6'
    if _HOSTNAME_RE.search(query):
        return 'hostname'
    for length, name in ((32, 'md5'), (40, 'sha1'), (64, 'sha256')):
        if re.search(r"^[A-Fa-f0-9]{%d}$" % length, query):
            return name
    return 'url' if 'http' in query else None


def _endpoints(querytype, query):
    if querytype in ('IPv4', 'IPv6'):
        return tuple(f'{querytype}/{query}/{section}'
                     for section in ('reputation', 'geo', 'malware', 'url_list', 'passive_dns'))
    if querytype == 'hostname':
        return (f'hostname/{query}/geo', f'hostname/{query}/malware', f'hostname/{query}/url_list',
                f'hostname/{query}/passive_dns', f'domain/{query}/malware', f'domain/{query}/url_list')
    if querytype in ('md5', 'sha1', 'sha256'):
        return (f'file/{query}/analysis',)
    return (f'url/{query}/url_list',)


def _dig(value, *keys):
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _field(name, value):
    return {'name': name, 'value': value}


def _joined(values):
    return ', '.join(sorted(str(value) for value in values))


def _analysis_fields(analysis):
    fields = []
    for results, wanted in ((_dig(analysis, 'plugins', 'exiftool', 'results'), _EXIFTOOL_FIELDS),
                            (_dig(analysis, 'info', 'results'), _INFO_FIELDS)):
        for key, title in wanted:
            value = str(results[key]) if isinstance(results, dict) and key in results else ''
            if value:
                fields.append(_field(title, value))
    for signature in _dig(analysis, 'plugins', 'cuckoo', 'result', 'signatures') or ():
        if not isinstance(signature, dict) or signature.get('name') != 'antivirus_virustotal':
            continue
        for key, title in (('data', 'Detections'), ('families', 'Families')):
            values = {v for entry in signature.get(key) or () if isinstance(entry, dict) for v in entry.values()}
            if values:
                fields.append(_field(title, _joined(values)))
    return fields


def _fields(answer):
    """What one endpoint's answer has to say, as fields. Every value is the API's."""
    fields = [_field(title, answer[key]) for key, title in _GEO_FIELDS if answer.get(key)]
    for entry in answer.get('data') or ():
        if isinstance(entry, dict) and 'hash' in entry and isinstance(entry.get('detections'), dict):
            detections = {d for d in entry['detections'].values() if d}
            if detections:
                fields.append(_field('Hash', f"{entry['hash']}: {_joined(detections)}"))
    urls = {entry['url'] for entry in answer.get('url_list') or () if isinstance(entry, dict) and entry.get('url')}
    if urls:
        fields.append(_field('Associated URLs', _joined(urls)))
    hostnames = set()
    for entry in answer.get('passive_dns') or ():
        if isinstance(entry, dict) and entry.get('hostname'):
            hostnames.add(entry['hostname'])
            if len(hostnames) > 20:
                break
    if hostnames:
        title = 'Passive DNS (*Note: only 20 entries shown*)' if len(hostnames) > 10 else 'Passive DNS'
        fields.append(_field(title, _joined(hostnames)))
    if isinstance(answer.get('analysis'), dict):
        fields.extend(_analysis_fields(answer['analysis']))
    return fields


def _fetch(endpoint, headers):
    """The fields of one endpoint, or None when it did not answer."""
    url = settings.APIURL['alienvault']['url'] + endpoint + '?limit=10'
    with requests.get(url, headers=headers, timeout=(10, 30), allow_redirects=False) as response:
        if response.status_code != 200:
            return None
        try:
            answer = response.json()
        except Exception:
            return None
    # An empty object or an error body is not "OTX knows nothing": only an answer
    # with a key these endpoints return counts, even when that key holds nothing.
    if not isinstance(answer, dict) or not _ANSWER_KEYS & answer.keys():
        return None
    return _fields(answer)


@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    usage = _text('You must specify an IP address, domain, hostname, URL or file hash!')
    if not params:
        return usage
    query = _STRIP_RE.sub('', params[0].lower())
    querytype = _querytype(query)
    if not querytype:
        return usage
    headers = {
        'Accept-Encoding': settings.CONTENTTYPE,
        'Content-Type': settings.CONTENTTYPE,
        'X-OTX-API-KEY': '%s' % settings.APIURL['alienvault']['key'],
    }
    try:
        endpoints = _endpoints(querytype, query)
        answers = {}
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(len(endpoints), 6))
        try:
            futures = {pool.submit(_fetch, endpoint, headers): endpoint for endpoint in endpoints}
            # Return at 25s so partial results reach the user before the
            # outer asyncio.timeout(30) in matterbot.handle_post fires.
            # Stragglers run to completion as orphans (bounded by the
            # per-call timeout=(10, 30) on each requests.get).
            done, _ = concurrent.futures.wait(list(futures), timeout=25)
            for future in done:
                try:
                    answers[futures[future]] = future.result()
                except Exception:
                    answers[futures[future]] = None
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        answered = [endpoint for endpoint in endpoints if answers.get(endpoint) is not None]
        if not answered:
            return _text(f'Failed AlienVault OTX lookup for `{query}`, check the API key or try again later ...')
        # In the order the endpoints are listed, and without the rows that the
        # hostname and domain endpoints both return.
        fields, seen = [], set()
        for endpoint in answered:
            for field in answers[endpoint]:
                key = (field['name'], str(field['value']))
                if key not in seen:
                    seen.add(key)
                    fields.append(field)
        missing = len(endpoints) - len(answered)
        if not fields and not missing:
            # Every endpoint answered and none knows the indicator: nothing to post.
            return {'messages': []}
        preamble = f'Lookup of `{query}`:' if fields else f'No data on `{query}` from the endpoints that answered.'
        if missing:
            preamble += f' *{missing} of {len(endpoints)} OTX endpoints did not answer.*'
        response = {'preamble': preamble}
        if fields:
            response['records'] = [{'fields': fields}]
        return {'source': 'AlienVault OTX', 'responses': [response]}
    except Exception:
        log.exception("alienvault module error")
        return _text('The AlienVault OTX lookup failed; see the bot log for details.')
