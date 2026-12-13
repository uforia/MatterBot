#!/usr/bin/env python3

from commands import cmdutils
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

def _plain(value):
    """A value from GreyNoise as text that cannot break out of a table cell or a code span."""
    return re.sub(r'[`|\r\n]', ' ', str(value)).strip()


def _code(value):
    return '`%s`' % _plain(value)


def _yes_no(value):
    return '`Yes`' if value is True else '`No`' if value is False else None


def _flags(codes):
    return ' '.join(sorted(':flag-%s:' % code.lower() for code in codes or []
                           if isinstance(code, str) and re.fullmatch(r'[A-Za-z]{2}', code)))


def _service_rows(service, restricted, full):
    """GreyNoise's "business service" record of an address, which v2 called RIOT."""
    found = service.get('found')
    if found is True:
        rows = [('RIOT', ':white_check_mark: `(benign)`')]
        fields = (('name', 'Service'), ('category', 'Service Category'), ('trust_level', 'Trust Level'))
        if full:
            fields += (('description', 'Service Description'), ('last_updated', 'Service Last Updated'))
        return rows + [(label, _code(service[field])) for field, label in fields if service.get(field)]
    if found is False:
        return [('RIOT', ':x: `(not in RIOT)`')]
    if 'business_service_intelligence' in restricted:
        # The answer lists what the key's plan leaves out; this is not "not in RIOT".
        return [('RIOT', '`not included in the plan of this API key`')]
    return [('RIOT', '`unknown`')]


def _scanner_rows(scanner, full):
    """GreyNoise's "internet scanner" record of an address, which v2 called noise."""
    if scanner.get('found') is not True:
        return [('Noise', '`No` (not observed scanning the Internet)')]
    rows = [('Noise', '`Yes`')]
    if scanner.get('classification'):
        rows.append(('Classification', _code(scanner['classification'])))
    if not full:
        return rows
    for field, label in (('actor', 'Actor'), ('first_seen', 'First Seen'), ('last_seen', 'Last Seen')):
        if scanner.get(field):
            rows.append((label, _code(scanner[field])))
    for field, label in (('spoofable', 'Spoofable'), ('vpn', 'Is this a VPN exit node?'), ('tor', 'Is this a TOR exit node?')):
        if _yes_no(scanner.get(field)):
            rows.append((label, _yes_no(scanner[field])))
    if scanner.get('vpn_service'):
        rows.append(('VPN Service', _code(scanner['vpn_service'])))
    tags = [tag for tag in scanner.get('tags') or [] if isinstance(tag, dict) and tag.get('name')]
    if tags:
        # Each tag says what GreyNoise makes of it: malicious, suspicious, benign or unknown.
        shown = ['%s (%s)' % (_code(tag['name']), _plain(tag.get('intention') or 'unknown').lower()) for tag in tags[:25]]
        if len(tags) > 25:
            shown.append('and %d more' % (len(tags) - 25))
        rows.append(('Behaviour', ', '.join(shown)))
    cves = [cve for cve in scanner.get('cves') or [] if isinstance(cve, str)]
    if cves:
        rows.append(('CVEs', ', '.join(_code(cve) for cve in cves[:25])))
    metadata = scanner.get('metadata') if isinstance(scanner.get('metadata'), dict) else {}
    for field, label in (('asn', 'ASN'), ('organization', 'Organisation'), ('category', 'Network Category'),
                         ('rdns', 'Reverse DNS'), ('os', 'Operating System')):
        if metadata.get(field):
            rows.append((label, _code(metadata[field])))
    origin = _flags([metadata.get('source_country_code')])
    if origin:
        city = ' ' + _code(metadata['source_city']) if metadata.get('source_city') else ''
        rows.append(('Origin Country', origin + city))
    targets = _flags(metadata.get('destination_country_codes'))
    if targets:
        rows.append(('Target Countries', targets))
    raw = scanner.get('raw_data') if isinstance(scanner.get('raw_data'), dict) else {}
    ports = ['%s/%s' % (scan.get('port'), str(scan.get('protocol')).lower())
             for scan in raw.get('scan') or [] if isinstance(scan, dict) and scan.get('port')]
    if ports:
        rows.append(('Ports Scanned', ', '.join(_code(port) for port in ports[:50])))
    http = raw.get('http') if isinstance(raw.get('http'), dict) else {}
    for field, label in (('path', 'Web Paths Scanned'), ('useragent', 'User Agents')):
        values = [value for value in http.get(field) or [] if isinstance(value, str) and value]
        if values:
            rows.append((label, ', '.join(_code(value) for value in values[:20])))
    for field, label in (('ja3', 'SSL/TLS Fingerprints'), ('hassh', 'HASSH Fingerprints')):
        prints = sorted({str(entry.get('fingerprint')).lower() for entry in raw.get(field) or []
                         if isinstance(entry, dict) and entry.get('fingerprint')})
        if prints:
            rows.append((label, ', '.join(_code(value) for value in prints[:20])))
    return rows


def _v3_message(querytype, answer):
    """The answer of GET /v3/ip/<address> as the table of one of the three lookups it replaced.

    v3 answers with two records for an address: what GreyNoise saw it do as a
    scanner (v2: /v2/noise/context and /v2/noise/quick) and whether it is a
    known business service (v2: /v2/riot).
    """
    service = answer.get('business_service_intelligence') if isinstance(answer.get('business_service_intelligence'), dict) else {}
    scanner = answer.get('internet_scanner_intelligence') if isinstance(answer.get('internet_scanner_intelligence'), dict) else {}
    request = answer.get('request_metadata') if isinstance(answer.get('request_metadata'), dict) else {}
    restricted = {field for field in request.get('restricted_fields') or [] if isinstance(field, str)}
    rows = [('IP Address', _code(answer.get('ip')))]
    if querytype != 'riot':
        rows += _scanner_rows(scanner, full=querytype == 'ipcontext')
    rows += _service_rows(service, restricted, full=querytype != 'ipquick')
    message = '\n| **GreyNoise** Lookup Type | `%s` |' % (querytype,)
    message += '\n| :- | :- |'
    for label, value in rows:
        message += '\n| **%s** | %s |' % (label, value)
    return message + '\n\n'


class _Refused(Exception):
    """GreyNoise answered with a status no lookup can use; the text is for the channel."""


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
        text = f"GreyNoise refused the `{querytype}` lookup for this API key (HTTP {status})"
    elif status == 410:
        text = f"GreyNoise has retired the address the `{querytype}` lookup uses (HTTP 410)"
    elif status == 429:
        text = "GreyNoise is rate-limiting this API key (HTTP 429)"
    else:
        text = f"GreyNoise did not answer the `{querytype}` lookup (HTTP {status})"
    raise _Refused(text + (f": `{said}`" if said else '.'))


@cmdutils.ai_accepts(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    keys = settings.APIURL['greynoise']['key']
    keys = [keys] if isinstance(keys, str) else list(keys or [])
    keys = [key for key in keys if key and not str(key).startswith('<')]
    if not keys:
        return {'messages': [{'text': 'GreyNoise is not configured. Set `key` in `settings.py` (a free account at https://viz.greynoise.io/ is enough).'}]}
    apikey = random.choice(keys)
    # Methods to query the current API account info (credits etc.)
    querytypes = {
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
    stripchars = '`\n\r\'\"'
    regex = re.compile('[%s]' % stripchars)
    messages = []
    try:
        if len(params)>0:
            querytype = params[0].lower() if params[0] in querytypes else 'community'
            if querytype not in querytypes:
                return
            APIENDPOINT = settings.APIURL['greynoise']['url']
            headers = {
                'accept':   settings.CONTENTTYPE,
                'key':      apikey,
            }
            if querytype == 'ping':
                APIENDPOINT += querytypes[querytype]
                with _get(APIENDPOINT, headers, querytype) as response:
                    json_response = response.json()
                    if isinstance(json_response, dict) and json_response.get('message') == 'pong':
                        # The answer names the offering and the plan; it had an expiration date once.
                        message =  '\n| **GreyNoise** | `Account Information` |'
                        message += '\n| :- | :- |'
                        for field, label in (('offering', 'Offering'), ('plan', 'Plan'), ('expiration', 'Expiration')):
                            if json_response.get(field):
                                message += '\n| **%s** | `%s` |' % (label, regex.sub('', str(json_response[field])))
                        message += '\n\n'
                        messages.append({'text': message})
            else:
                if len(params)>1:
                    query = params[1:]
                else:
                    query = params[0].strip()
                    if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-65535]*)?$", query) or \
                       re.search(r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))", query):
                        querytype = 'community'
                        query = [query]
                if len(query):
                    if querytype == 'community':
                        query = query[0].strip()
                        APIENDPOINT += urllib.parse.quote(querytypes[querytype]+'%s' % (query,))
                        with _get(APIENDPOINT, headers, querytype) as response:
                            json_response = response.json()
                            if response.status_code in (200,404):
                                message =  '\n| **GreyNoise** Lookup Type | `%s` |' % (querytype)
                                message += '\n| :- | :- |'
                                fields = {
                                    'ip': 'IP Address',
                                    'noise': 'Noise',
                                    'riot': 'RIOT',
                                    'message': 'Context',
                                }
                                for field in fields:
                                    if field in json_response:
                                        message += '\n| **%s** | `%s` |' % (fields[field],json_response[field])
                                message += '\n\n'
                                messages.append({'text': message})
                    if querytype in ('ipcontext', 'ipquick', 'riot'):
                        query = query[0].strip()
                        APIENDPOINT += urllib.parse.quote(querytypes[querytype]+'%s' % (query,))
                        with _get(APIENDPOINT, headers, querytype) as response:
                            json_response = response.json()
                            if response.status_code == 200 and isinstance(json_response, dict):
                                messages.append({'text': _v3_message(querytype, json_response)})
                            else:
                                messages.append({'text': f"GreyNoise has nothing on `{regex.sub('', query)}`."})
                    if querytype == 'timeline':
                        filtertype = query[0].strip().lower().split(':')[0]
                        filtervalues = query[0].strip().lower().split(':')[1:]
                        filtertypes = {
                            'daily': {
                                'endpoint': 'daily-summary',
                                'filters': {
                                    'days': 1,
                                    'cursor': None,
                                    'limit': 50,
                                },
                            },
                            'hourly': {
                                'endpoint': 'hourly-summary',
                                'filters': {
                                    'days': 1,
                                    'cursor': None,
                                    'limit': 50,
                                },
                            },
                            'field': {
                                'endpoint': 'timeline',
                                'filters': {
                                    'days': 1,
                                    'field': [
                                        'destination_port',
                                        'http_path',
                                        'http_user_agent',
                                        'source_asn',
                                        'source_org',
                                        'tag_ids',
                                        'classification',
                                    ],
                                    'granularity': '1d',
                                },
                            },
                        }
                        if filtertype in filtertypes:
                            filterdict = {}
                            queryfilter = filtertypes[filtertype]
                            query = query[1].strip()
                            APIENDPOINT += urllib.parse.quote(querytypes[querytype]+'%s' % (query,))
                            APIENDPOINT += '/'+urllib.parse.quote(queryfilter['endpoint'])+'?'
                            if len(filtervalues):
                                filtervalues = ':'.join(filtervalues).split(',')
                            for filtervalue in filtervalues:
                                name, value = filtervalue.split(':')
                                filterdict[name] = value
                            for field in queryfilter['filters']:
                                if field not in filterdict:
                                    if field != 'field':
                                        if queryfilter['filters'][field]:
                                            filterdict[field] = queryfilter['filters'][field]
                            for field in filterdict:
                                APIENDPOINT += '%s=' % (field,)
                                APIENDPOINT += urllib.parse.quote('%s' % (filterdict[field],))
                                APIENDPOINT += '&'
                            APIENDPOINT = APIENDPOINT.strip('&')
                            with _get(APIENDPOINT, headers, querytype) as response:
                                json_response = response.json()
                                if 'message' in json_response:
                                    if json_response['message'] == 'Forbidden':
                                        messages.append({'text': 'Your API key does not have access to the GreyNoise timeline functionality.'})
                                else:
                                    # Timeline rendering is unimplemented — the original author left
                                    # a `print(json_response)` placeholder noting they could not
                                    # complete it without a working API key. Don't leak the response
                                    # body to stdout/log; tell the user instead.
                                    messages.append({'text': 'GreyNoise timeline rendering is not yet implemented in this module.'})
                    if querytype in ('gnql', 'gnqlstats'):
                        # Listed in the help since the start; no code ever ran for them.
                        messages.append({'text': f"GreyNoise `{querytype}` lookups are not implemented in this module."})
                    if querytype == 'similarity':
                        query = query[0].strip()
                        APIENDPOINT += urllib.parse.quote(querytypes[querytype]+'%s' % (query,))
                        with _get(APIENDPOINT, headers, querytype) as response:
                            json_response = response.json()
                            if 'message' in json_response:
                                if json_response['message'] == 'Forbidden':
                                    messages.append({'text': 'Your API key does not have access to the GreyNoise similarity functionality.'})
                            else:
                                # Similarity rendering is unimplemented — same placeholder shape
                                # as the timeline branch above. Do not print() the response body.
                                messages.append({'text': 'GreyNoise similarity rendering is not yet implemented in this module.'})
    except _Refused as refusal:
        messages.append({'text': str(refusal)})
    except Exception:
        log.exception("greynoise module error")
        messages.append({'text': 'The GreyNoise lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
