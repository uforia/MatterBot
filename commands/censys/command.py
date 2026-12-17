#!/usr/bin/env python3
"""What the reply shows.

A host as a field/value record (the AS, the country by
`cmdutils.country_field()`, DNS names each a typed field, the services'
vulnerabilities by severity) and its services as a table with the TLS version
named (the key exchange group when Censys gives no version), `tone` danger for
a threat and warning for a critical or high vulnerability; a certificate as a
record and the addresses offering it as a table; Censys's JSON as uploads.
"""

from commands import cmdutils
import datetime
import ipaddress
import json
import re
import logging
import requests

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

log = logging.getLogger('MatterBot')

# The Censys Platform API (https://docs.censys.com/reference/get-started). The
# Legacy Search API this module used (search.censys.io/api/v2, an API ID and a
# secret) was switched off on 30 September 2026.
QUERYTYPES = ('ip', 'cert', 'credits', 'account')
_SHA256_RE = re.compile(r'^[A-Fa-f0-9]{64}$')
_STRIP_RE = re.compile('[`|\n\r\'"]')
MAX_ROWS = 10       # names, labels, and addresses that offer a certificate
MAX_SERVICES = 25   # services in a host's table
MAX_VULNS = 25      # vulnerabilities in a host record
# Tls.version_selected is an enum (https://docs.censys.com/reference/v3-globaldata-asset-host).
_TLS = {'ss_lv_2': 'SSLv2', 'ss_lv_3': 'SSLv3', 'tlsv1_0': 'TLSv1.0', 'tlsv1_1': 'TLSv1.1', 'tlsv1_2': 'TLSv1.2',
        'tlsv1_3': 'TLSv1.3', 'dtlsv1_0': 'DTLSv1.0', 'dtlsv1_2': 'DTLSv1.2', 'dtlsv1_3': 'DTLSv1.3'}
# A vulnerability's severity, worst first.
_SEVERITY = ('critical', 'high', 'medium', 'low')


class _Refused(Exception):
    """Censys answered, but not with what was asked for. The text is for the channel."""


def _configured(name):
    value = settings.APIURL['censys'].get(name)
    return value if value and not str(value).startswith('<') else None


def _headers():
    headers = {
        'Accept': settings.CONTENTTYPE,
        'Content-Type': settings.CONTENTTYPE,
        'Authorization': 'Bearer %s' % (_configured('token'),),
    }
    # Starter and paid accounts act for an organization; a Free account has none.
    if _configured('organization'):
        headers['X-Organization-ID'] = str(_configured('organization'))
    return headers


def _plain(value, limit=60):
    """A value from Censys as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _why(response):
    """What Censys said was wrong, from either of its two error shapes."""
    try:
        answer = response.json()
    except ValueError:
        return ''
    if not isinstance(answer, dict):
        return ''
    error = answer.get('error')
    if isinstance(error, dict):                      # 401: {"error": {"message": ...}}
        text = _plain(error.get('message') or error.get('status') or '', 200).rstrip('.')
    elif isinstance(error, str):
        text = _plain(error, 200)
    else:                                            # the others: a problem document
        text = _plain(answer.get('detail') or answer.get('title') or '', 200).rstrip('.')
    return '`%s`' % (text,) if text else ''


def _ask(method, path, what, body=None):
    """(the `result` of one call, the response). The result is None when Censys does not know the thing."""
    url = settings.APIURL['censys']['url'].rstrip('/') + path
    if method == 'POST':
        response = requests.post(url, headers=_headers(), data=json.dumps(body), timeout=(10, 30))
    else:
        response = requests.get(url, headers=_headers(), timeout=(10, 30))
    if response.status_code == 404:
        return None, response
    if response.status_code != 200:
        why = _why(response)
        why = ': ' + why if why else ''
        if response.status_code == 401:
            raise _Refused('Censys refused the token%s. Check `token` in `settings.py`.' % (why,))
        if response.status_code == 403:
            raise _Refused('Censys does not allow %s with this account%s.' % (what, why))
        if response.status_code == 429:
            raise _Refused('Censys says the rate limit or the credits of this account are used up%s.' % (why,))
        raise _Refused('Censys answered %s with HTTP %s%s.' % (what, response.status_code, why))
    try:
        answer = response.json()
    except ValueError:
        raise _Refused('Censys answered %s with something that is not JSON.' % (what,))
    result = answer.get('result') if isinstance(answer, dict) else None
    if not isinstance(result, dict):
        raise _Refused('Censys answered %s without a result.' % (what,))
    return result, response


def _upload(querytype, response):
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    return {'filename': 'censys-%s-%s.json' % (querytype, stamp), 'bytes': response.content}


def _dicts(values):
    return [value for value in values or [] if isinstance(value, dict)]


def _strings(values):
    return [str(value) for value in values or [] if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip()]


def _typed_ip(name, value):
    field = {'name': name, 'value': str(value)}
    try:
        field['stixtype'] = 'ipv4-addr' if ipaddress.ip_address(str(value)).version == 4 else 'ipv6-addr'
    except ValueError:
        pass
    return field


def _attribute(item, keys=('vendor', 'product', 'version')):
    """An operating system or a piece of software, as `vendor product version`."""
    words = []
    for key in keys:
        value = item.get(key)
        if isinstance(value, (str, int)) and str(value).strip() and str(value) not in words:
            words.append(str(value))
    return ' '.join(words)


def _vulns(service):
    """A service's vulnerabilities as (id, severity), worst first."""
    found = []
    for vuln in _dicts(service.get('vulns')):
        ident = vuln.get('id') or vuln.get('name')
        if isinstance(ident, str) and ident.strip():
            severity = str(vuln.get('severity') or '').lower()
            found.append((ident, severity))
    return sorted(found, key=lambda item: (_SEVERITY.index(item[1]) if item[1] in _SEVERITY else len(_SEVERITY), item[0]))


def _service(service):
    products = []
    for software in _dicts(service.get('software')):
        name = _attribute(software, ('product', 'version'))
        if name and name not in products:
            products.append(name)
    threats = sorted({str(threat['name']) for threat in _dicts(service.get('threats')) if threat.get('name')})
    tls = service.get('tls') if isinstance(service.get('tls'), dict) else {}
    version = str(tls.get('version_selected') or '')
    # Without a version, Censys may still name the key exchange group (X25519MLKEM768 for 8.8.8.8 on 443 and 853).
    group = tls.get('key_exchange_group') if isinstance(tls.get('key_exchange_group'), str) else ''
    banner = ' '.join(''.join(c if c.isprintable() else ' ' for c in str(service.get('banner') or '')).split())
    return {'fields': [
        {'name': 'Port', 'value': str(service.get('port', '-'))},
        {'name': 'Proto', 'value': str(service.get('transport_protocol') or '-')},
        {'name': 'Service', 'value': str(service.get('protocol') or '-')},
        {'name': 'TLS', 'value': _TLS.get(version.lower(), version) or group or '-'},
        {'name': 'Product', 'value': ', '.join(products) or '-'},
        {'name': 'Threats', 'value': ', '.join(threats) or '-'},
        {'name': 'Vulns', 'value': str(len(_vulns(service))) if _vulns(service) else '-'},
        {'name': 'Banner', 'value': (banner[:60] + '…' if len(banner) > 60 else banner) or '-'},
    ]}


def _host_fields(asset, services):
    fields = [_typed_ip('IP Address', asset.get('ip') or '-')]
    routing = asset.get('autonomous_system') if isinstance(asset.get('autonomous_system'), dict) else {}
    if isinstance(routing.get('asn'), int) and not isinstance(routing.get('asn'), bool):
        fields.append({'name': 'ASN', 'value': 'AS%d' % (routing['asn'],)})
    name = routing.get('name') or routing.get('description')
    if name:
        fields.append({'name': 'AS Name', 'value': str(name)})
    location = asset.get('location') if isinstance(asset.get('location'), dict) else {}
    if location.get('country_code') or location.get('country'):
        fields.append(cmdutils.country_field(location.get('country_code') or '', location.get('country')))
    if location.get('city'):
        fields.append({'name': 'City', 'value': str(location['city'])})
    system = asset.get('operating_system') if isinstance(asset.get('operating_system'), dict) else {}
    if system.get('product'):
        fields.append({'name': 'OS', 'value': _attribute(system)})
    labels = sorted({str(label['value']) for label in _dicts(asset.get('labels')) if label.get('value')})
    if labels:
        fields.append({'name': 'Labels', 'value': ', '.join(labels[:MAX_ROWS])})
    dns = asset.get('dns') if isinstance(asset.get('dns'), dict) else {}
    forward = dns.get('forward_dns') if isinstance(dns.get('forward_dns'), dict) else {}
    names = list(forward) or _strings(dns.get('names'))
    # A field is defanged at its first dot only, so each name is a field of its own.
    for name in names[:MAX_ROWS]:
        record = forward.get(name) if isinstance(forward.get(name), dict) else {}
        kind = str(record.get('record_type') or '').upper()
        fields.append({'name': f'DNS Name ({kind})' if kind in ('A', 'AAAA') else 'DNS Name', 'value': str(name), 'stixtype': 'domain-name'})
    if len(names) > MAX_ROWS:
        fields.append({'name': 'DNS Names', 'value': f'and {len(names) - MAX_ROWS} more'})
    reverse = dns.get('reverse_dns') if isinstance(dns.get('reverse_dns'), dict) else {}
    fields += [{'name': 'Reverse DNS', 'value': name, 'stixtype': 'domain-name'} for name in _strings(reverse.get('names'))[:MAX_ROWS]]
    vulns = sorted({vuln for service in services for vuln in _vulns(service)},
                   key=lambda item: (_SEVERITY.index(item[1]) if item[1] in _SEVERITY else len(_SEVERITY), item[0]))
    if vulns:
        shown = ', '.join(f'{ident} ({severity})' if severity else ident for ident, severity in vulns[:MAX_VULNS])
        more = f' …(+{len(vulns) - MAX_VULNS} more)' if len(vulns) > MAX_VULNS else ''
        fields.append({'name': 'Vulnerabilities', 'value': shown + more})
    return fields, vulns


def _lookup_ip(ip):
    result, response = _ask('GET', '/global/asset/host/%s' % (ip,), 'this lookup')
    if result is None:
        return {'messages': [{'text': 'Censys does not know `%s`.' % (_plain(ip),)}]}
    asset = result.get('resource') if isinstance(result.get('resource'), dict) else {}
    services = _dicts(asset.get('services'))
    fields, vulns = _host_fields(asset, services)
    first = {'preamble': 'Censys host record for `%s`:' % (_plain(ip),), 'render': 'kv', 'records': [{'fields': fields}]}
    if any(_dicts(service.get('threats')) for service in services):
        first['tone'] = 'danger'
    elif any(severity in ('critical', 'high') for _, severity in vulns):
        first['tone'] = 'warning'
    responses = [first]
    if services:
        services.sort(key=lambda service: (service.get('port') if isinstance(service.get('port'), int) else 0,
                                           str(service.get('transport_protocol'))))
        shown = services[:MAX_SERVICES]
        table = {'paragraph': 'Services (%d of %d)' % (len(shown), len(services)), 'render': 'table',
                 'records': [_service(service) for service in shown]}
        if len(services) > len(shown):
            table['raw_markdown'] = '_The JSON file has the rest._'
        responses.append(table)
    elif len(fields) == 1:
        first = {'preamble': 'Censys knows `%s`, and nothing about it.' % (_plain(ip),)}
        responses = [first]
    return {'source': 'Censys', 'responses': responses, 'uploads': [_upload('ip', response)]}


def _lookup_certificate(sha256):
    sha256 = sha256.lower()
    result, response = _ask('GET', '/global/asset/certificate/%s' % (sha256,), 'a certificate lookup')
    if result is None:
        return {'messages': [{'text': 'Censys does not know the certificate `%s`.' % (_plain(sha256, 64),)}]}
    certificate = result.get('resource') if isinstance(result.get('resource'), dict) else {}
    parsed = certificate.get('parsed') if isinstance(certificate.get('parsed'), dict) else {}
    validity = parsed.get('validity_period') if isinstance(parsed.get('validity_period'), dict) else {}
    fields = [{'name': 'Subject', 'value': str(parsed.get('subject_dn') or '-')},
              {'name': 'Issuer', 'value': str(parsed.get('issuer_dn') or '-')},
              {'name': 'Valid From', 'value': str(validity.get('not_before') or '-')},
              {'name': 'Valid To', 'value': str(validity.get('not_after') or '-')}]
    names = _strings(certificate.get('names'))
    fields += [{'name': 'Name', 'value': name, 'stixtype': 'domain-name'} for name in names[:MAX_ROWS]]
    if len(names) > MAX_ROWS:
        fields.append({'name': 'Names', 'value': f'and {len(names) - MAX_ROWS} more'})
    first = {'preamble': 'Censys certificate `%s`:' % (_plain(sha256, 64),), 'render': 'kv', 'records': [{'fields': fields}]}
    if certificate.get('revoked') is True:
        fields.append({'name': 'Revoked', 'value': 'yes'})
        first['tone'] = 'danger'
    responses, uploads = [first], [_upload('cert', response)]
    # Where it is offered is a search, which a Free account may not run.
    try:
        found, response = _ask('POST', '/global/search/query', 'a search', {
            'query': 'host.services.cert.fingerprint_sha256 = "%s"' % (sha256,),
            'page_size': MAX_ROWS})
    except _Refused as refused:
        responses.append({'preamble': 'Where this certificate is offered was not looked up. %s' % (refused,)})
        return {'source': 'Censys', 'responses': responses, 'uploads': uploads}
    hits = [hit['host_v1'] for hit in _dicts((found or {}).get('hits')) if isinstance(hit.get('host_v1'), dict)]
    if not hits:
        responses.append({'preamble': 'Censys finds no address that offers this certificate now.'})
        return {'source': 'Censys', 'responses': responses, 'uploads': uploads}
    total = (found or {}).get('total_hits')
    paragraph = 'Offered by'
    if isinstance(total, (int, float)) and not isinstance(total, bool) and total > len(hits):
        paragraph += ' (the first %d of %d)' % (len(hits), total)
    rows = []
    for hit in hits:
        asset = hit.get('resource') if isinstance(hit.get('resource'), dict) else {}
        ports = sorted({service.get('port') for service in _dicts(hit.get('matched_services'))
                        if isinstance(service.get('port'), int) and not isinstance(service.get('port'), bool)})
        reverse = _strings(((asset.get('dns') or {}).get('reverse_dns') or {}).get('names'))
        name = {'name': 'Reverse DNS', 'value': reverse[0] + (f' (+{len(reverse) - 1})' if len(reverse) > 1 else ''),
                'stixtype': 'domain-name'} if reverse else {'name': 'Reverse DNS', 'value': '-'}
        rows.append({'fields': [_typed_ip('IP Address', asset.get('ip') or '-'),
                                {'name': 'Ports', 'value': ', '.join(str(port) for port in ports) or '-'}, name]})
    responses.append({'paragraph': paragraph, 'render': 'table', 'records': rows})
    uploads.append(_upload('cert-hosts', response))
    return {'source': 'Censys', 'responses': responses, 'uploads': uploads}


def _credits():
    organization = _configured('organization')
    if organization:
        result, _ = _ask('GET', '/accounts/organizations/%s/credits' % (organization,), 'reading the credits')
        who = 'organization `%s`' % (_plain(organization),)
    else:
        result, _ = _ask('GET', '/accounts/users/credits', 'reading the credits')
        who = 'this Free account'
    if result is None:
        return {'messages': [{'text': 'Censys has no credit balance for %s. A Starter or paid account needs `organization` in `settings.py`.' % (who,)}]}
    fields = [{'name': 'Credits Left', 'value': str(result.get('balance', '?'))}]
    if result.get('resets_at'):
        fields.append({'name': 'Next Reset', 'value': str(result['resets_at'])})
    expirations = [e for e in _dicts(result.get('credit_expirations')) if e.get('expires_at')]
    if expirations:
        first = min(expirations, key=lambda e: str(e['expires_at']))
        fields.append({'name': 'First to Expire', 'value': '%s credits at %s' % (first.get('balance', '?'), first['expires_at'])})
    return {'source': 'Censys', 'responses': [{'preamble': 'Censys account information for %s:' % (who,), 'render': 'kv',
                                               'records': [{'fields': fields}]}]}


def _address(value):
    """The IP address in what was typed (`[1.2.3.4]`, `1.2.3.4:443`), or None. An IPv6 zone is no address here."""
    value = value.strip('`').replace('[.]', '.').replace('[', '').replace(']', '')
    if '%' in value:
        return None
    for candidate in (value, value.rsplit(':', 1)[0]):
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


@cmdutils.ai_accepts(cmdutils.IP)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    usage = {'messages': [{'text': 'Specify a Censys query type: `' + '`, `'.join(QUERYTYPES) + '`'}]}
    if not params:
        return usage
    querytype = params[0].lower()
    if _address(params[0]):
        querytype, params = 'ip', [params[0]]
    elif _SHA256_RE.match(params[0].strip('`')):
        querytype, params = 'cert', [params[0]]
    else:
        params = params[1:]
    if querytype not in QUERYTYPES:
        return usage
    if not _configured('token'):
        return {'messages': [{'text': 'Censys is not configured. Set `token` in `settings.py` to a personal access token '
                                      '(https://accounts.censys.io/settings/personal-access-tokens).'}]}
    try:
        if querytype == 'ip':
            ip = _address(params[0]) if params else None
            if not ip:
                return {'messages': [{'text': 'Censys `ip` search: give an IP address.'}]}
            return _lookup_ip(ip)
        if querytype == 'cert':
            sha256 = params[0].strip('`') if params else ''
            if not _SHA256_RE.match(sha256):
                return {'messages': [{'text': 'Censys `cert` search: give the SHA256 fingerprint of a certificate.'}]}
            return _lookup_certificate(sha256)
        return _credits()
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("censys module error")
        return {'messages': [
            {'text': 'The Censys lookup failed; see the bot log for details.'}
        ]}
