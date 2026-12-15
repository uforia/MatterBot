#!/usr/bin/env python3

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
_WORD_RE = re.compile(r'[\w.:%/+-]+')
MAX_ROWS = 10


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
    """A value from Censys as text that cannot break a table cell or a code span."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _code(value, limit=60):
    text = _plain(value, limit)
    return '`%s`' % (text,) if text else '-'


def _word(value, limit=60):
    """A port, a protocol, a date or a number as it is when it is one word; anything else in a code span."""
    text = _plain(value, limit)
    return text if _WORD_RE.fullmatch(text) else _code(value, limit)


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
    return {'text': 'Censys JSON output:', 'uploads': [
        {'filename': 'censys-%s-%s.json' % (querytype, stamp), 'bytes': response.content}]}


def _lookup_ip(ip):
    result, response = _ask('GET', '/global/asset/host/%s' % (ip,), 'this lookup')
    if result is None:
        return [{'text': 'Censys does not know `%s`.' % (ip,)}]
    asset = result.get('resource') or {}
    text = 'Censys `ip` search for `%s`:' % (ip,)
    facts = []
    routing = asset.get('autonomous_system') or {}
    if routing.get('asn'):
        name = routing.get('name') or routing.get('description')
        facts.append('**AS**: `AS%s`%s' % (_plain(routing['asn']), ' ' + _code(name) if name else ''))
    location = asset.get('location') or {}
    place = ', '.join(str(location[k]) for k in ('city', 'country') if location.get(k))
    if place:
        facts.append('**Location**: %s' % (_code(place),))
    system = asset.get('operating_system') or {}
    if system.get('product'):
        facts.append('**OS**: %s' % (_code(' '.join(str(system[k]) for k in ('vendor', 'product', 'version') if system.get(k))),))
    labels = [_code(label.get('value')) for label in asset.get('labels') or [] if isinstance(label, dict) and label.get('value')]
    if labels:
        facts.append('**Labels**: %s' % (', '.join(labels[:MAX_ROWS]),))
    services = [service for service in asset.get('services') or [] if isinstance(service, dict)]
    if facts:
        text += '\n\n' + '\n'.join(facts)
    if services:
        text += '\n\n| Port | Proto | Service | SSL/TLS | Product | Banner |\n| -:| -:| -:| -:|:- |:- |\n'
        for service in services:
            products = []
            for software in service.get('software') or []:
                if isinstance(software, dict) and software.get('product'):
                    name = _code(' '.join(str(software[k]) for k in ('product', 'version') if software.get(k)), 40)
                    if name not in products:
                        products.append(name)
            threats = [_code(threat.get('name')) for threat in service.get('threats') or []
                       if isinstance(threat, dict) and threat.get('name')]
            product = ', '.join(products) or '-'
            if threats:
                product += ' :warning: ' + ', '.join(threats)
            text += '| %s | %s | %s | %s | %s | %s |\n' % (
                _word(service.get('port', '-')),
                _word(service.get('transport_protocol') or '-'),
                _code(service.get('protocol') or ''),
                _word((service.get('tls') or {}).get('version_selected') or '-'),
                product,
                _code(service.get('banner') or ''))
    dns = asset.get('dns') or {}
    forward = dns.get('forward_dns') if isinstance(dns.get('forward_dns'), dict) else {}
    names = ['`%s` (%s)' % (_plain(name), _word((record or {}).get('record_type') or '?'))
             for name, record in forward.items()]
    if not names:
        names = ['`%s`' % (_plain(name),) for name in dns.get('names') or []]
    reverse = ['`%s`' % (_plain(name),) for name in (dns.get('reverse_dns') or {}).get('names') or []]
    if names or reverse:
        text += '\n\n---\n\n'
        if names:
            more = ' and %d more' % (len(names) - MAX_ROWS,) if len(names) > MAX_ROWS else ''
            text += '**Associated DNS records**: %s%s\n' % (', '.join(names[:MAX_ROWS]), more)
        if reverse:
            text += '**Reverse DNS names**: %s\n' % (', '.join(reverse[:MAX_ROWS]),)
    if not (facts or services or names or reverse):
        text += ' Censys knows the address, and nothing about it.'
    return [{'text': text}, _upload('ip', response)]


def _lookup_certificate(sha256):
    sha256 = sha256.lower()
    result, response = _ask('GET', '/global/asset/certificate/%s' % (sha256,), 'a certificate lookup')
    if result is None:
        return [{'text': 'Censys does not know the certificate `%s`.' % (sha256,)}]
    certificate = result.get('resource') or {}
    parsed = certificate.get('parsed') or {}
    validity = parsed.get('validity_period') or {}
    text = 'Censys SHA256 certificate fingerprint search for: `%s`\n\n' % (sha256,)
    rows = [('Subject', _code(parsed.get('subject_dn') or '', 120)),
            ('Issuer', _code(parsed.get('issuer_dn') or '', 120)),
            ('Valid', '%s to %s' % (_word(validity.get('not_before') or '?'), _word(validity.get('not_after') or '?'))),
            ('Names', ', '.join('`%s`' % (_plain(name),) for name in (certificate.get('names') or [])[:MAX_ROWS]) or '-')]
    if certificate.get('revoked'):
        rows.append(('Revoked', 'yes'))
    text += '| | |\n|:- |:- |\n' + ''.join('| **%s** | %s |\n' % row for row in rows)
    messages = [{'text': text}, _upload('cert', response)]
    # Where it is offered is a search, which a Free account may not run.
    try:
        found, response = _ask('POST', '/global/search/query', 'a search', {
            'query': 'host.services.cert.fingerprint_sha256 = "%s"' % (sha256,),
            'page_size': MAX_ROWS})
    except _Refused as refused:
        messages.append({'text': 'Where this certificate is offered was not looked up. %s' % (refused,)})
        return messages
    hits = [hit['host_v1'] for hit in (found or {}).get('hits') or []
            if isinstance(hit, dict) and isinstance(hit.get('host_v1'), dict)]
    if not hits:
        messages.append({'text': 'Censys finds no address that offers this certificate now.'})
        return messages
    total = (found or {}).get('total_hits')
    text = '**Offered by**'
    if isinstance(total, (int, float)) and total > len(hits):
        text += ' (the first %d of %d)' % (len(hits), total)
    text += ':\n\n| IP address | Ports | Reverse DNS |\n|:- |:- |:- |\n'
    for hit in hits:
        asset = hit.get('resource') or {}
        ports = sorted({service.get('port') for service in hit.get('matched_services') or []
                        if isinstance(service, dict) and isinstance(service.get('port'), int)})
        reverse = ((asset.get('dns') or {}).get('reverse_dns') or {}).get('names') or []
        text += '| %s | %s | %s |\n' % (_code(asset.get('ip') or ''), ', '.join(str(port) for port in ports) or '-',
                                        ', '.join('`%s`' % (_plain(name),) for name in reverse[:3]) or '-')
    messages.append({'text': text})
    messages.append(_upload('cert-hosts', response))
    return messages


def _credits():
    organization = _configured('organization')
    if organization:
        result, _ = _ask('GET', '/accounts/organizations/%s/credits' % (organization,), 'reading the credits')
        who = 'organization `%s`' % (_plain(organization),)
    else:
        result, _ = _ask('GET', '/accounts/users/credits', 'reading the credits')
        who = 'this Free account'
    if result is None:
        return [{'text': 'Censys has no credit balance for %s. A Starter or paid account needs `organization` in `settings.py`.' % (who,)}]
    text = 'Censys account information for %s:' % (who,)
    text += '\n**Credits left**: %s' % (_word(result.get('balance', '?')),)
    if result.get('resets_at'):
        text += '\n**Next reset at**: %s' % (_word(result['resets_at']),)
    expirations = [e for e in result.get('credit_expirations') or [] if isinstance(e, dict) and e.get('expires_at')]
    if expirations:
        first = min(expirations, key=lambda e: str(e['expires_at']))
        text += '\n**First to expire**: %s credits at %s' % (_word(first.get('balance', '?')), _word(first['expires_at']))
    return [{'text': text}]


def _address(value):
    """The IP address in what was typed (`[1.2.3.4]`, `1.2.3.4:443`), or None."""
    value = value.strip('`').replace('[.]', '.').replace('[', '').replace(']', '')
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
            return {'messages': _lookup_ip(ip)}
        if querytype == 'cert':
            sha256 = params[0].strip('`') if params else ''
            if not _SHA256_RE.match(sha256):
                return {'messages': [{'text': 'Censys `cert` search: give the SHA256 fingerprint of a certificate.'}]}
            return {'messages': _lookup_certificate(sha256)}
        return {'messages': _credits()}
    except _Refused as refused:
        return {'messages': [{'text': str(refused)}]}
    except Exception:
        log.exception("censys module error")
        return {'messages': [
            {'text': 'The Censys lookup failed; see the bot log for details.'}
        ]}
